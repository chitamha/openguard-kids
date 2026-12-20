"""
Kiểm thử đơn vị cho Nhiệm vụ 02/12 của TV1 (F1, F5, M6, NT2, NT3):
- agent/core/clock_guard.py (Chống lùi giờ & lệch múi giờ Cloud UTC)
- agent/core/config.py (OGK_SERVER_URL Cloud/Local & mã hóa Windows DPAPI)
- agent/storage/local_cache.py (SQLite WAL offline & batch idempotency_key)
- agent/storage/acl_manager.py (Khóa ACL bằng icacls SID)
"""

from __future__ import annotations

import base64
import contextlib
import ctypes
from datetime import datetime, timedelta, timezone
import json
import logging
import os
from pathlib import Path
import sqlite3
import struct
import subprocess
from typing import Any

import pytest

from agent.core import config as config_mod
from agent.core.clock_guard import (
    ClockCheckResult,
    ClockGuard,
    parse_utc_timestamp,
)
from agent.core.config import (
    AESGCM_DPAPI_PREFIX,
    AESGCM_ENV_PREFIX,
    DATA_BLOB,
    DEFAULT_OFFLINE_MAX_DAYS,
    DEFAULT_POLICY_TZ_OFFSET_HOURS,
    DEFAULT_SERVER_URL,
    ENV_FAIL_MODE,
    ENV_MASTER_KEY,
    ENV_OFFLINE_MAX_DAYS,
    ENV_POLICY_TZ_OFFSET,
    ENV_SERVER_URL,
    AgentConfig,
    AgentConfigManager,
    build_ws_commands_url,
    dpapi_protect,
    dpapi_unprotect,
    extract_server_hostname,
    hash_uninstall_recovery_code,
    normalize_server_url,
    verify_uninstall_recovery_code,
)
from agent.core.time_tracker import TimeSnapshot, TimeTracker
from agent.enforcers.lock import LockResult, ScreenLocker
from agent.storage import acl_manager as acl_mod
from agent.storage.acl_manager import (
    SID_ADMINISTRATORS,
    SID_AUTHENTICATED_USERS,
    SID_EVERYONE,
    SID_SYSTEM,
    SID_USERS,
    apply_directory_acl,
    build_icacls_command,
    verify_directory_acl,
)
from agent.storage.local_cache import (
    LocalCache,
    default_data_dir,
    default_db_path,
    normalize_app_subject,
    sanitize_subject_for_request,
    validate_nt2_subject,
)


class _ManualClock:
    """Đồng hồ giả lập có thể điều chỉnh tiến/lùi cho kiểm thử ClockGuard."""

    def __init__(self, initial: float = 0.0) -> None:
        """Khởi tạo mốc thời gian ban đầu (giây)."""
        self.now = initial

    def __call__(self) -> float:
        """Trả về mốc thời gian hiện tại."""
        return self.now

    def advance(self, seconds: float) -> None:
        """Tăng hoặc giảm thời gian giả lập theo số giây."""
        self.now += seconds


class _FakeCrypt32:
    """Giả lập thư viện Win32 crypt32 cho CryptProtectData / UnprotectData."""

    def __init__(
        self,
        *,
        protect_ok: int = 1,
        unprotect_ok: int = 1,
    ) -> None:
        """Khởi tạo cờ thành công/thất bại và bộ đệm giữ vùng nhớ giả."""
        self.protect_ok = protect_ok
        self.unprotect_ok = unprotect_ok
        self._allocated: list[Any] = []
        self.last_flags: int = 0

    def _fill_blob(self, out_ptr: Any, payload: bytes) -> None:
        """Ghi bytes vào con trỏ DATA_BLOB đích."""
        out_ref = ctypes.cast(out_ptr, ctypes.POINTER(DATA_BLOB)).contents
        buf = ctypes.create_string_buffer(payload, max(1, len(payload)))
        self._allocated.append(buf)
        out_ref.cbData = len(payload)
        out_ref.pbData = ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))

    def CryptProtectData(
        self,
        p_in: Any,
        _descr: Any,
        _entropy: Any,
        _reserved: Any,
        _prompt: Any,
        flags: int,
        p_out: Any,
    ) -> int:
        """Mã hóa XOR đơn giản để kiểm chứng luồng gọi DPAPI."""
        self.last_flags = flags
        if self.protect_ok == 0:
            return 0
        in_ref = ctypes.cast(p_in, ctypes.POINTER(DATA_BLOB)).contents
        raw = ctypes.string_at(in_ref.pbData, in_ref.cbData)
        masked = bytes(b ^ 0x5A for b in raw)
        self._fill_blob(p_out, masked)
        return 1

    def CryptUnprotectData(
        self,
        p_in: Any,
        _descr: Any,
        _entropy: Any,
        _reserved: Any,
        _prompt: Any,
        flags: int,
        p_out: Any,
    ) -> int:
        """Giải mã XOR đối xứng cho dữ liệu đã qua CryptProtectData."""
        self.last_flags = flags
        if self.unprotect_ok == 0:
            return 0
        in_ref = ctypes.cast(p_in, ctypes.POINTER(DATA_BLOB)).contents
        raw = ctypes.string_at(in_ref.pbData, in_ref.cbData)
        plain = bytes(b ^ 0x5A for b in raw)
        self._fill_blob(p_out, plain)
        return 1


class _FakeKernel32:
    """Giả lập kernel32.LocalFree để xác minh không rò rỉ bộ nhớ DPAPI."""

    def __init__(self) -> None:
        """Khởi tạo bộ đếm số lần giải phóng vùng nhớ DPAPI."""
        self.freed_count = 0

    def LocalFree(self, _ptr: Any) -> int:
        """Ghi nhận lệnh giải phóng con trỏ vùng nhớ DPAPI."""
        self.freed_count += 1
        return 0


class _FakeWinDLL:
    """Đối tượng giả lập ctypes.windll chứa crypt32 và kernel32."""

    def __init__(self, crypt32: _FakeCrypt32, kernel32: _FakeKernel32) -> None:
        """Gắn hai DLL giả lập."""
        self.crypt32 = crypt32
        self.kernel32 = kernel32


def test_local_cache_policy_nt2_events_requests_and_purge(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Kiểm tra SQLite WAL, chính sách offline, NT2, batch retry và F3."""
    monkeypatch.setenv("PROGRAMDATA", str(tmp_path / "ProgramData"))
    assert default_data_dir() == tmp_path / "ProgramData" / "OpenGuardKids"
    assert default_db_path() == (
        tmp_path / "ProgramData" / "OpenGuardKids" / "agent.db"
    )

    assert validate_nt2_subject("tiktok.com", allow_app_name=False) == (
        "tiktok.com"
    )
    with pytest.raises(ValueError, match="empty"):
        validate_nt2_subject("   ")
    with pytest.raises(ValueError, match="URL paths"):
        validate_nt2_subject("https://tiktok.com/@user")
    with pytest.raises(ValueError, match="whitespace"):
        validate_nt2_subject("Title - Chrome")
    with pytest.raises(ValueError, match="valid FQDN"):
        validate_nt2_subject("notepad", allow_app_name=False)

    assert sanitize_subject_for_request(
        "https://www.khanacademy.org/math?topic=1"
    ) == "www.khanacademy.org"
    assert sanitize_subject_for_request("example.com/bai-hoc") == (
        "example.com"
    )
    assert sanitize_subject_for_request(r"C:\Apps\StudyTool.exe") == (
        "StudyTool.exe"
    )
    assert sanitize_subject_for_request("roblox.com") == "roblox.com"
    assert sanitize_subject_for_request(
        r"C:\Games\League of Legends.exe"
    ) == "League_of_Legends.exe"
    assert sanitize_subject_for_request("Genshin Impact.exe") == (
        "Genshin_Impact.exe"
    )
    assert normalize_app_subject("  My   Game.exe  ") == "My_Game.exe"
    with pytest.raises(ValueError, match="empty"):
        normalize_app_subject("   ")
    with pytest.raises(ValueError, match="control"):
        normalize_app_subject("bad\x01.exe")
    with pytest.raises(ValueError, match="empty"):
        sanitize_subject_for_request("  ")
    with pytest.raises(ValueError, match="Cannot extract domain"):
        sanitize_subject_for_request("http:///no-host")
    assert sanitize_subject_for_request("youtube.com:443") == "youtube.com"
    with pytest.raises(ValueError, match="NT2"):
        sanitize_subject_for_request("youtube.com:badport")
    with pytest.raises(ValueError, match="forbidden"):
        validate_nt2_subject("foo..bar")
    with pytest.raises(ValueError, match="forbidden"):
        validate_nt2_subject("user@example.com")
    with pytest.raises(ValueError, match="255"):
        validate_nt2_subject("a" * 256)
    with pytest.raises(ValueError, match="valid FQDN or executable"):
        validate_nt2_subject("-bad.example.com")

    # Kiểm tra nâng cấp schema cũ chưa có cột child_id (ALTER TABLE)
    legacy_db = tmp_path / "legacy.db"
    with contextlib.closing(sqlite3.connect(legacy_db)) as conn, conn:
        conn.execute(
            """
            CREATE TABLE cached_policy (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                policy_version INTEGER NOT NULL,
                daily_limit_minutes INTEGER NOT NULL,
                weekend_limit_minutes INTEGER NOT NULL,
                schedule_matrix TEXT NOT NULL,
                blocked_app_hashes TEXT NOT NULL,
                blocked_domains TEXT NOT NULL,
                whitelist_domains TEXT NOT NULL,
                safesearch_enforced INTEGER NOT NULL,
                hmac_signature TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            """
        )
    upgraded_cache = LocalCache(legacy_db)
    upgraded_saved = upgraded_cache.save_policy({"policy_version": 2})
    assert upgraded_saved["child_id"] == 0
    assert upgraded_saved["blocked_domains"] is None
    upgraded_loaded = upgraded_cache.load_policy()
    assert upgraded_loaded is not None
    assert upgraded_loaded["blocked_domains"] is None

    cache = LocalCache(tmp_path / "agent.db")
    assert cache.db_path == tmp_path / "agent.db"
    assert cache.load_policy() is None
    assert cache.get_policy_version() == 0

    with pytest.raises(ValueError, match="non-negative"):
        cache.save_policy({"policy_version": -1})
    with pytest.raises(ValueError, match="schedule"):
        cache.save_policy({"policy_version": 1, "schedule_matrix": "bad"})

    saved = cache.save_policy(
        {
            "child_id": 42,
            "policy_version": 4,
            "daily_limit_minutes": 90,
            "weekend_limit_minutes": 150,
            "schedule_matrix": "1" * 336,
            "blocked_app_hashes": ["AB" * 32],
            "blocked_domains": ["TikTok.com"],
            "whitelist_domains": ["111.vn"],
            "safesearch_enforced": True,
            "hmac_signature": "sig_hex_01",
        }
    )
    assert saved["child_id"] == 42
    assert saved["policy_version"] == 4
    assert cache.get_policy_version() == 4
    loaded = cache.load_policy()
    assert loaded is not None
    assert loaded["child_id"] == 42
    assert loaded["blocked_app_hashes"] == ["ab" * 32]
    assert loaded["blocked_domains"] == ["tiktok.com"]

    with pytest.raises(ValueError, match="event_type"):
        cache.enqueue_event("  ", "tiktok.com")
    with pytest.raises(ValueError, match="duration_sec"):
        cache.enqueue_event("app_usage", "code.exe", duration_sec=-5)
    with pytest.raises(ValueError, match="forbidden field"):
        cache.enqueue_event(
            "app_usage",
            "chrome.exe",
            extra_fields={"window_title": "Secret Chat"},
        )
    with pytest.raises(ValueError, match="forbidden field"):
        cache.enqueue_event(
            "app_usage",
            "chrome.exe",
            extra_fields={"meta": {"window_title": "secret"}},
        )
    with pytest.raises(ValueError, match="forbidden field"):
        cache.enqueue_event(
            "app_usage",
            "chrome.exe",
            extra_fields={"items": [{"clipboard": "copied"}]},
        )
    with pytest.raises(ValueError, match="NT2"):
        cache.enqueue_event("web_blocked", "https://youtube.com/watch?v=123")

    assert cache.peek_pending_batch() is None
    with pytest.raises(ValueError, match="limit"):
        cache.peek_pending_batch(limit=0)

    ev1 = cache.enqueue_event(
        "web_blocked",
        "tiktok.com",
        extra_fields={"source": "dns_proxy", "tags": ["ok"]},
    )
    ev2 = cache.enqueue_event(
        "app_blocked",
        "lol.exe",
        duration_sec=0,
        timestamp="2026-12-02T08:00:00Z",
        sha256="cd" * 32,
    )
    assert ev1 > 0 and ev2 > ev1
    assert cache.count_pending_events() == 2

    batch1 = cache.peek_pending_batch(limit=10)
    assert batch1 is not None
    batch_key, events = batch1
    assert len(events) == 2
    assert events[0]["subject"] == "tiktok.com"
    assert events[1]["sha256"] == "cd" * 32

    # Lần peek lại dù dùng limit nhỏ hơn vẫn giữ đủ 2 event gắn batch_key
    # để ack_batch() không làm mất sự kiện (P1-09).
    batch_retry = cache.peek_pending_batch(limit=1)
    assert batch_retry is not None
    assert batch_retry[0] == batch_key
    assert len(batch_retry[1]) == 2
    assert cache.ack_batch(batch_key) == 2
    assert cache.count_pending_events() == 0
    assert cache.peek_pending_batch() is None

    # Hàng đợi yêu cầu của trẻ (NT3)
    with pytest.raises(ValueError, match="request_type"):
        cache.enqueue_child_request("delete_all", "test")
    with pytest.raises(ValueError, match="reason"):
        cache.enqueue_child_request("more_time", "   ")
    with pytest.raises(ValueError, match="requested_minutes"):
        cache.enqueue_child_request(
            "more_time", "Học bài", requested_minutes=0
        )
    with pytest.raises(ValueError, match="limit"):
        cache.list_pending_requests(limit=0)

    r1 = cache.enqueue_child_request(
        "more_time", "Em làm nốt bài tập", requested_minutes=15
    )
    r2 = cache.enqueue_child_request(
        "unblock",
        "Trang học lập trình bị chặn nhầm",
        target_subject="https://docs.python.org/3/tutorial/",
    )
    pending_reqs = cache.list_pending_requests()
    assert [r["id"] for r in pending_reqs] == [r1, r2]
    assert pending_reqs[1]["target_subject"] == "docs.python.org"
    assert cache.mark_request_synced(r1) is True
    assert cache.mark_request_synced(r1) is False
    assert cache.count_pending_requests() == 1

    # Tạo thêm 55 yêu cầu để xác minh count_pending_requests không bị trần 50
    for idx in range(54):
        cache.enqueue_child_request("more_time", f"Xin lan {idx}")
    assert cache.count_pending_requests() == 55

    # Trạng thái bền vững & xóa toàn bộ dữ liệu theo F3
    with pytest.raises(ValueError, match="State key"):
        cache.set_state("  ", "val")
    assert cache.get_state("missing") is None
    assert cache.get_float_state("missing") is None
    cache.set_state("bad_num", "not-a-float")
    assert cache.get_float_state("bad_num") is None
    cache.set_state("inf_num", "inf")
    assert cache.get_float_state("inf_num") is None
    with pytest.raises(ValueError, match="finite"):
        cache.set_float_state("nan_num", float("nan"))

    cache.set_float_state("quota_used", 123.5)
    assert cache.get_float_state("quota_used") == pytest.approx(123.5)

    # Kiểm tra migration thêm quota/schedule_limited_domains & purge_queues
    legacy_db = tmp_path / "legacy_cache.db"
    with contextlib.closing(sqlite3.connect(legacy_db)) as conn, conn:
        conn.execute(
            """
            CREATE TABLE cached_policy (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                policy_version INTEGER NOT NULL,
                daily_limit_minutes INTEGER NOT NULL,
                weekend_limit_minutes INTEGER NOT NULL,
                schedule_matrix TEXT NOT NULL,
                blocked_app_hashes TEXT NOT NULL,
                blocked_domains TEXT NOT NULL,
                whitelist_domains TEXT NOT NULL,
                safesearch_enforced INTEGER NOT NULL,
                hmac_signature TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            """
        )
    migrated = LocalCache(legacy_db)
    migrated.save_policy(
        {
            "policy_version": 2,
            "quota_limited_domains": ["roblox.com"],
            "schedule_limited_domains": ["youtube.com"],
        }
    )
    loaded_m = migrated.load_policy()
    assert loaded_m is not None
    assert loaded_m["quota_limited_domains"] == ["roblox.com"]
    migrated.enqueue_event("web_blocked", "tiktok.com")
    migrated.enqueue_child_request("more_time", "Need 10m")
    migrated.purge_queues()
    assert migrated.count_pending_events() == 0
    assert migrated.count_pending_requests() == 0

    cache.purge_all_data()
    assert cache.load_policy() is None
    assert cache.count_pending_events() == 0
    assert cache.list_pending_requests() == []
    assert cache.get_float_state("quota_used") is None


def test_acl_manager_icacls_posix_and_verification(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Kiểm tra tạo lệnh icacls chuẩn SID, xử lý lỗi và xác minh ACL."""
    target_dir = tmp_path / "OpenGuardKids"

    cmd_strict = build_icacls_command(target_dir)
    assert cmd_strict == [
        "icacls",
        str(target_dir),
        "/inheritance:r",
        "/remove:g",
        SID_USERS,
        SID_AUTHENTICATED_USERS,
        SID_EVERYONE,
        "/grant:r",
        f"{SID_SYSTEM}:(OI)(CI)F",
        f"{SID_ADMINISTRATORS}:(OI)(CI)F",
    ]
    cmd_read = build_icacls_command(target_dir, allow_users_read=True)
    assert f"{SID_USERS}:(OI)(CI)R" in cmd_read
    assert "/remove:g" not in cmd_read
    assert "/T" not in cmd_read

    # Nhánh POSIX (Linux CI): giả lập _posix_mode để chạy chuẩn trên mọi OS
    posix_res = apply_directory_acl(target_dir, os_name="posix")
    assert posix_res.applied is True
    assert posix_res.returncode == 0
    _ = acl_mod._posix_mode(target_dir)

    monkeypatch.setattr(acl_mod, "_posix_mode", lambda _p: 0o40700)
    assert verify_directory_acl(target_dir, os_name="posix") is True

    monkeypatch.setattr(acl_mod, "_posix_mode", lambda _p: 0o40755)
    assert verify_directory_acl(target_dir, os_name="posix") is False

    assert verify_directory_acl(tmp_path / "missing_dir", os_name="nt") is (
        False
    )

    # Nhánh Windows icacls thành công
    captured_cmds: list[list[str]] = []

    def _ok_runner(
        cmd: list[str], **_kwargs: Any
    ) -> subprocess.CompletedProcess[str]:
        captured_cmds.append(cmd)
        if "/grant:r" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "Successfully", "")
        stdout = (
            f"{target_dir} NT AUTHORITY\\SYSTEM:(OI)(CI)(F)\n"
            "              BUILTIN\\Administrators:(OI)(CI)(F)\n"
            "              BUILTIN\\Users:(OI)(CI)(RX)\n"
            "Successfully processed 1 files; Failed processing 0 files\n"
        )
        return subprocess.CompletedProcess(cmd, 0, stdout, "")

    nt_res = apply_directory_acl(
        target_dir, allow_users_read=True, runner=_ok_runner, os_name="nt"
    )
    assert nt_res.applied is True
    assert len(captured_cmds) == 1
    assert verify_directory_acl(target_dir, runner=_ok_runner, os_name="nt")

    # Phát hiện lỗi nếu Users/Authenticated Users được cấp quyền ghi/sửa (F/GW)
    def _unsafe_runner(
        cmd: list[str], **_kwargs: Any
    ) -> subprocess.CompletedProcess[str]:
        stdout = f"{target_dir} BUILTIN\\Users:(OI)(CI)(F)\n"
        return subprocess.CompletedProcess(cmd, 0, stdout, "")

    assert (
        verify_directory_acl(target_dir, runner=_unsafe_runner, os_name="nt")
        is False
    )

    def _unsafe_sid_runner(
        cmd: list[str], **_kwargs: Any
    ) -> subprocess.CompletedProcess[str]:
        stdout = f"{target_dir} *S-1-5-11:(OI)(CI)(R,WD)\n"
        return subprocess.CompletedProcess(cmd, 0, stdout, "")

    assert (
        verify_directory_acl(
            target_dir, runner=_unsafe_sid_runner, os_name="nt"
        )
        is False
    )

    # Bỏ qua ACE (DENY) và không bắt nhầm tên user chứa chuỗi "users"
    def _deny_and_custom_user_runner(
        cmd: list[str], **_kwargs: Any
    ) -> subprocess.CompletedProcess[str]:
        stdout = (
            f"{target_dir} BUILTIN\\Users:(DENY)(W)\n"
            "              LOCAL\\sys_users_svc:(OI)(CI)(F)\n"
        )
        return subprocess.CompletedProcess(cmd, 0, stdout, "")

    assert (
        verify_directory_acl(
            target_dir, runner=_deny_and_custom_user_runner, os_name="nt"
        )
        is True
    )

    # Lỗi returncode != 0, stdout rỗng và OSError/TimeoutExpired
    def _fail_runner(
        cmd: list[str], **_kwargs: Any
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(cmd, 5, "", "Access denied")

    fail_res = apply_directory_acl(
        target_dir, runner=_fail_runner, os_name="nt"
    )
    assert fail_res.applied is False
    assert fail_res.returncode == 5
    assert (
        verify_directory_acl(target_dir, runner=_fail_runner, os_name="nt")
        is False
    )

    def _empty_runner(
        cmd: list[str], **_kwargs: Any
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(cmd, 0, "   ", "")

    assert (
        verify_directory_acl(target_dir, runner=_empty_runner, os_name="nt")
        is False
    )

    def _timeout_runner(*_args: Any, **_kwargs: Any) -> Any:
        raise subprocess.TimeoutExpired(cmd="icacls", timeout=15.0)

    timeout_res = apply_directory_acl(
        target_dir, runner=_timeout_runner, os_name="nt"
    )
    assert timeout_res.applied is False
    assert timeout_res.returncode == -1
    assert (
        verify_directory_acl(target_dir, runner=_timeout_runner, os_name="nt")
        is False
    )

    # Phát hiện DACL rỗng trên agent.db và đồng bộ quyền con khi có tệp
    (target_dir / "agent.db").write_text("sqlite", encoding="utf-8")

    def _empty_dacl_child_runner(
        cmd: list[str], **_kwargs: Any
    ) -> subprocess.CompletedProcess[str]:
        if cmd[1].endswith("agent.db"):
            stdout = (
                f"{target_dir / 'agent.db'} \n"
                "Successfully processed 1 files; Failed processing 0 files\n"
            )
            return subprocess.CompletedProcess(cmd, 0, stdout, "")
        return _ok_runner(cmd)

    assert (
        verify_directory_acl(
            target_dir, runner=_empty_dacl_child_runner, os_name="nt"
        )
        is False
    )

    captured_cmds.clear()
    with_child_res = apply_directory_acl(
        target_dir, runner=_ok_runner, os_name="nt"
    )
    assert with_child_res.applied is True
    assert len(captured_cmds) == 2
    assert "/reset" in captured_cmds[1] and "/T" in captured_cmds[1]

    def _child_ok_runner(
        cmd: list[str], **_kwargs: Any
    ) -> subprocess.CompletedProcess[str]:
        if cmd[1].endswith("agent.db"):
            stdout = (
                f"{target_dir / 'agent.db'} "
                "NT AUTHORITY\\SYSTEM:(I)(F)\n"
                "    BUILTIN\\Administrators:(I)(F)\n"
            )
            return subprocess.CompletedProcess(cmd, 0, stdout, "")
        return _ok_runner(cmd)

    assert verify_directory_acl(
        target_dir, runner=_child_ok_runner, os_name="nt"
    )

    def _reset_fail_runner(
        cmd: list[str], **_kwargs: Any
    ) -> subprocess.CompletedProcess[str]:
        if "/reset" in cmd:
            return subprocess.CompletedProcess(cmd, 5, "", "Reset denied")
        return subprocess.CompletedProcess(cmd, 0, "Successfully", "")

    reset_fail = apply_directory_acl(
        target_dir, runner=_reset_fail_runner, os_name="nt"
    )
    assert reset_fail.applied is False
    assert reset_fail.returncode == 5


def test_config_urls_dpapi_and_manager_persistence(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Kiểm tra chuẩn hóa OGK_SERVER_URL Cloud/Local và mã hóa DPAPI."""
    _ = config_mod._get_windll()

    # URL Cloud VPS (HTTPS/WSS) & Local (HTTP/WS)
    assert normalize_server_url("https://ogk.example.com/api/v1/") == (
        "https://ogk.example.com"
    )
    assert extract_server_hostname("HTTPS://Ogk.Example.com:8443/") == (
        "ogk.example.com"
    )
    assert build_ws_commands_url(
        "https://ogk.example.com", "dev_01"
    ) == "wss://ogk.example.com/ws/commands?client_type=agent&device_id=dev_01"
    assert build_ws_commands_url(
        "http://127.0.0.1:8000/", "dev_02"
    ) == "ws://127.0.0.1:8000/ws/commands?client_type=agent&device_id=dev_02"

    for bad_url in (
        "",
        "ftp://ogk.example.com",
        "http://127.0.0.1/?a=1",
        "https://user:pass@ogk.example.com",
    ):
        with pytest.raises(ValueError, match="OGK_SERVER_URL"):
            normalize_server_url(bad_url)

    assert normalize_server_url("http://[::1]:8000/") == "http://[::1]:8000"

    with pytest.raises(ValueError, match="fail_mode"):
        AgentConfig(fail_mode="invalid_mode")
    with pytest.raises(ValueError, match="offline_max_days"):
        AgentConfig(offline_max_days=0)
    with pytest.raises(ValueError, match="offline_max_days"):
        AgentConfig(offline_max_days=True)
    with pytest.raises(ValueError, match="policy_timezone_offset_hours"):
        AgentConfig(policy_timezone_offset_hours=True)
    with pytest.raises(ValueError, match="policy_timezone_offset_hours"):
        AgentConfig(policy_timezone_offset_hours=20)

    cfg = AgentConfig(
        server_url="https://vps.openguard.vn",
        device_id="dev_vps_99",
        access_token="tok_123",
    )
    assert cfg.offline_max_days == DEFAULT_OFFLINE_MAX_DAYS
    assert (
        cfg.policy_timezone_offset_hours == DEFAULT_POLICY_TZ_OFFSET_HOURS
    )
    assert cfg.policy_timezone == timezone(timedelta(hours=7))
    assert cfg.api_base_url == "https://vps.openguard.vn/api/v1"
    assert cfg.is_https is True
    assert cfg.is_enrolled is True
    assert cfg.server_hostname == "vps.openguard.vn"
    assert cfg.ws_commands_url().startswith("wss://vps.openguard.vn/ws/")

    # Kiểm thử khai báo prototype argtypes/restype trên mọi OS
    class _FnWithProto:
        argtypes: Any = None
        restype: Any = None

    proto_dll = type(
        "_ProtoDLL",
        (),
        {
            "crypt32": type(
                "_C32",
                (),
                {
                    "CryptProtectData": _FnWithProto(),
                    "CryptUnprotectData": _FnWithProto(),
                },
            )(),
            "kernel32": type("_K32", (), {"LocalFree": _FnWithProto()})(),
        },
    )()
    config_mod._configure_dpapi_prototypes(proto_dll)
    assert proto_dll.kernel32.LocalFree.argtypes == [ctypes.c_void_p]

    # Kiểm thử Win32 DPAPI qua fake windll
    crypt32 = _FakeCrypt32()
    kernel32 = _FakeKernel32()
    fake_dll = _FakeWinDLL(crypt32, kernel32)

    secret_bytes = b"super-secret-jwt-and-hmac"
    cipher = dpapi_protect(secret_bytes, local_machine=True, windll=fake_dll)
    assert cipher != secret_bytes
    assert dpapi_unprotect(cipher, windll=fake_dll) == secret_bytes
    assert kernel32.freed_count == 2

    crypt32.protect_ok = 0
    with pytest.raises(OSError, match="CryptProtectData"):
        dpapi_protect(secret_bytes, local_machine=False, windll=fake_dll)
    crypt32.protect_ok = 1

    crypt32.unprotect_ok = 0
    with pytest.raises(OSError, match="CryptUnprotectData"):
        dpapi_unprotect(cipher, windll=fake_dll)

    # Kiểm thử đính kèm winerror từ kernel32.GetLastError
    kernel32.GetLastError = lambda: 5  # type: ignore[attr-defined]
    crypt32.protect_ok = 0
    with pytest.raises(OSError, match="winerror=5"):
        dpapi_protect(secret_bytes, local_machine=True, windll=fake_dll)
    crypt32.protect_ok = 1
    crypt32.unprotect_ok = 1

    # Kiểm thử băm & xác minh PBKDF2 mã khôi phục offline
    with pytest.raises(ValueError, match="at least"):
        hash_uninstall_recovery_code("short")
    with pytest.raises(ValueError, match="iterations"):
        hash_uninstall_recovery_code("SafeCode1234", iterations=0)
    rec_hash = hash_uninstall_recovery_code("SafeCode1234", iterations=1000)
    assert verify_uninstall_recovery_code("SafeCode1234", rec_hash) is True
    assert verify_uninstall_recovery_code("WrongCode123", rec_hash) is False
    assert verify_uninstall_recovery_code("", rec_hash) is False
    assert verify_uninstall_recovery_code("SafeCode1234", "bad$fmt") is False
    assert (
        verify_uninstall_recovery_code(
            "SafeCode1234", "pbkdf2_sha256$10$!!!$###"
        )
        is False
    )
    assert (
        verify_uninstall_recovery_code(
            "SafeCode1234", "pbkdf2_sha256$0$AA==$AA=="
        )
        is False
    )

    monkeypatch.setattr(config_mod, "_get_windll", lambda: None)
    with pytest.raises(OSError, match="windll"):
        dpapi_protect(secret_bytes)
    with pytest.raises(OSError, match="windll"):
        dpapi_unprotect(cipher)

    # Lưu/nạp config.json với AES-GCM + DPAPI & kiểm định toàn vẹn/AAD
    cfg_path = tmp_path / "cfg" / "config.json"
    env_map: dict[str, str] = {}
    manager = AgentConfigManager(
        cfg_path,
        protect_fn=lambda data: b"ENC:" + data[::-1],
        unprotect_fn=lambda data: data[4:][::-1],
        env=env_map,
    )
    assert manager.config_path == cfg_path
    initial = manager.load()
    assert initial.server_url == DEFAULT_SERVER_URL
    assert initial.is_enrolled is False
    manager.save(initial)

    saved_path = manager.save(
        AgentConfig(
            server_url="https://cloud.ogk.vn",
            device_id="dev_10",
            access_token="access_secret_val",
            refresh_token="refresh_secret_val",
            hmac_secret="hmac_secret_val",
            fail_mode="fail_closed",
            offline_max_days=5,
            policy_timezone_offset_hours=7,
        )
    )
    raw_disk = saved_path.read_text(encoding="utf-8")
    assert "access_secret_val" not in raw_disk
    assert "hmac_secret_val" not in raw_disk
    assert AESGCM_DPAPI_PREFIX in raw_disk

    reloaded = manager.load()
    assert reloaded.server_url == "https://cloud.ogk.vn"
    assert reloaded.access_token == "access_secret_val"
    assert reloaded.refresh_token == "refresh_secret_val"
    assert reloaded.hmac_secret == "hmac_secret_val"
    assert reloaded.fail_mode == "fail_closed"
    assert reloaded.offline_max_days == 5
    assert reloaded.policy_timezone_offset_hours == 7

    # Tráo ciphertext giữa 2 trường hoặc làm hỏng payload phải bị InvalidTag
    tampered_obj = json.loads(cfg_path.read_text(encoding="utf-8"))
    orig_hmac = tampered_obj["hmac_secret"]
    tampered_obj["hmac_secret"] = tampered_obj["access_token"]
    cfg_path.write_text(json.dumps(tampered_obj), encoding="utf-8")
    with pytest.raises(ValueError, match="AES-GCM"):
        manager.load()

    tampered_obj["hmac_secret"] = (
        f"{AESGCM_DPAPI_PREFIX}"
        + base64.b64encode(b"x").decode("ascii")
    )
    cfg_path.write_text(json.dumps(tampered_obj), encoding="utf-8")
    with pytest.raises(ValueError, match="header"):
        manager.load()

    tampered_obj["hmac_secret"] = (
        f"{AESGCM_DPAPI_PREFIX}"
        + base64.b64encode(struct.pack(">H", 1) + b"abcd").decode("ascii")
    )
    cfg_path.write_text(json.dumps(tampered_obj), encoding="utf-8")
    with pytest.raises(ValueError, match="payload"):
        manager.load()

    tampered_obj["hmac_secret"] = orig_hmac
    cfg_path.write_text(json.dumps(tampered_obj), encoding="utf-8")

    # P1-07: ENV tạm thời ghi đè load() nhưng update_tokens() không ghi đè đĩa
    env_map[ENV_SERVER_URL] = "http://127.0.0.1:8000"
    env_map[ENV_FAIL_MODE] = "fail_open"
    env_map[ENV_OFFLINE_MAX_DAYS] = "3"
    env_map[ENV_POLICY_TZ_OFFSET] = "8"
    overridden = manager.load()
    assert overridden.server_url == "http://127.0.0.1:8000"
    assert overridden.fail_mode == "fail_open"
    assert overridden.offline_max_days == 3
    assert overridden.policy_timezone_offset_hours == 8

    updated = manager.update_tokens(
        device_id="dev_11",
        access_token="new_acc",
        refresh_token="new_ref",
        hmac_secret="new_hmac",
    )
    assert updated.device_id == "dev_11"
    assert updated.access_token == "new_acc"

    env_map.clear()
    after_clear = manager.load()
    assert after_clear.server_url == "https://cloud.ogk.vn"
    assert after_clear.fail_mode == "fail_closed"
    assert after_clear.offline_max_days == 5
    assert after_clear.access_token == "new_acc"

    # Kiểm thử AES-GCM với khóa môi trường OGK_MASTER_KEY (hex & base64)
    key_bytes = os.urandom(32)
    env_map[ENV_MASTER_KEY] = key_bytes.hex()
    env_cfg_path = tmp_path / "cfg" / "env_config.json"
    env_mgr = AgentConfigManager(env_cfg_path, env=env_map)
    env_mgr.save(
        AgentConfig(
            server_url="https://env.ogk.vn",
            device_id="dev_env",
            access_token="env_secret",
        )
    )
    assert AESGCM_ENV_PREFIX in env_cfg_path.read_text(encoding="utf-8")
    env_map[ENV_MASTER_KEY] = base64.b64encode(key_bytes).decode("ascii")
    assert env_mgr.load().access_token == "env_secret"

    env_obj = json.loads(env_cfg_path.read_text(encoding="utf-8"))
    raw_env_blob = bytearray(
        base64.b64decode(env_obj["access_token"][len(AESGCM_ENV_PREFIX):])
    )
    raw_env_blob[-1] ^= 0xFF
    env_obj["access_token"] = (
        f"{AESGCM_ENV_PREFIX}"
        + base64.b64encode(bytes(raw_env_blob)).decode("ascii")
    )
    env_cfg_path.write_text(json.dumps(env_obj), encoding="utf-8")
    with pytest.raises(ValueError, match="AES-GCM"):
        env_mgr.load()

    env_obj["access_token"] = (
        f"{AESGCM_ENV_PREFIX}" + base64.b64encode(b"short").decode("ascii")
    )
    env_cfg_path.write_text(json.dumps(env_obj), encoding="utf-8")
    with pytest.raises(ValueError, match="payload"):
        env_mgr.load()

    env_map[ENV_MASTER_KEY] = "not!valid!base64!"
    with pytest.raises(ValueError, match="OGK_MASTER_KEY"):
        env_mgr.load()

    env_map[ENV_MASTER_KEY] = "z" * 64
    with pytest.raises(ValueError, match="32 bytes"):
        env_mgr.load()

    env_map[ENV_MASTER_KEY] = base64.b64encode(b"short").decode("ascii")
    with pytest.raises(ValueError, match="32 bytes"):
        env_mgr.load()

    env_map.pop(ENV_MASTER_KEY)
    with pytest.raises(ValueError, match="Missing OGK_MASTER_KEY"):
        env_mgr.load()

    # Tương thích ngược dpapi:, mặc định chặn plaintext legacy, JSON lỗi
    raw_obj = json.loads(cfg_path.read_text(encoding="utf-8"))
    legacy_b64 = base64.b64encode(b"ENC:" + b"old_tok"[::-1]).decode("ascii")
    raw_obj["access_token"] = f"dpapi:{legacy_b64}"
    raw_obj["hmac_secret"] = "legacy_plain"
    raw_obj["refresh_token"] = ""
    cfg_path.write_text(json.dumps(raw_obj), encoding="utf-8")
    with pytest.raises(ValueError, match="legacy secret rejected"):
        manager.load()

    legacy_mgr = AgentConfigManager(
        cfg_path,
        protect_fn=lambda data: b"ENC:" + data[::-1],
        unprotect_fn=lambda data: data[4:][::-1],
        env=env_map,
        allow_legacy_plaintext=True,
    )
    legacy = legacy_mgr.load()
    assert legacy.access_token == "old_tok"
    assert legacy.hmac_secret == "legacy_plain"
    assert legacy.refresh_token is None

    # Từ chối Base64 chứa ký tự rác & wrapped_dek vượt 65535
    bad_b64_obj = dict(raw_obj)
    bad_b64_obj["hmac_secret"] = f"{AESGCM_DPAPI_PREFIX}!!!abc###"
    cfg_path.write_text(json.dumps(bad_b64_obj), encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid base64"):
        manager.load()

    acl_calls: list[Path] = []
    big_mgr = AgentConfigManager(
        tmp_path / "cfg" / "big.json",
        protect_fn=lambda _data: b"Z" * 70_000,
        unprotect_fn=lambda data: data,
        env={},
        acl_applier=lambda d: acl_calls.append(Path(d)),
    )
    with pytest.raises(ValueError, match="DEK length"):
        big_mgr.save(AgentConfig(access_token="tok"))
    assert acl_calls == []

    ok_acl_mgr = AgentConfigManager(
        tmp_path / "cfg" / "acl_ok.json",
        protect_fn=lambda data: b"ENC:" + data[::-1],
        unprotect_fn=lambda data: data[4:][::-1],
        env={},
        acl_applier=lambda d: acl_calls.append(Path(d)),
    )
    ok_acl_mgr.save(AgentConfig(access_token="tok_ok"))
    assert len(acl_calls) == 1

    # Bản mã 1 byte bị từ chối sớm theo ngưỡng nonce + 16-byte tag
    short_env = struct.pack(">H", 3) + b"ENC" + (b"N" * 12) + b"X"
    short_obj = dict(raw_obj)
    short_obj["hmac_secret"] = (
        f"{AESGCM_DPAPI_PREFIX}" + base64.b64encode(short_env).decode("ascii")
    )
    cfg_path.write_text(json.dumps(short_obj), encoding="utf-8")
    with pytest.raises(ValueError, match="payload"):
        manager.load()

    # Từ chối bool ngay cả khi sửa trực tiếp thành true trong JSON
    raw_obj["offline_max_days"] = True
    cfg_path.write_text(json.dumps(raw_obj), encoding="utf-8")
    with pytest.raises(ValueError, match="boolean"):
        manager.load()

    cfg_path.write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError, match="JSON must be an object"):
        manager.load()


def test_clock_guard_anti_rollback_sqlite_persistence_and_cloud_utc(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Kiểm tra M6: lùi giờ 3h, qua reboot SQLite & lệch múi giờ UTC+7/UTC."""
    with pytest.raises(ValueError, match="rollback_tolerance_sec"):
        ClockGuard(rollback_tolerance_sec=-1.0)
    with pytest.raises(ValueError, match="forward_jump_tolerance_sec"):
        ClockGuard(forward_jump_tolerance_sec=-1.0)
    with pytest.raises(ValueError, match="server_drift_threshold_sec"):
        ClockGuard(server_drift_threshold_sec=-1.0)
    with pytest.raises(ValueError, match="persist_interval_sec"):
        ClockGuard(persist_interval_sec=-1.0)
    assert ClockGuard().check().tampered is False

    # Kiểm tra parse_utc_timestamp các định dạng
    with pytest.raises(ValueError, match="boolean"):
        parse_utc_timestamp(True)
    with pytest.raises(ValueError, match="finite"):
        parse_utc_timestamp(float("inf"))
    with pytest.raises(ValueError, match="empty"):
        parse_utc_timestamp("  ")

    epoch_ref = parse_utc_timestamp("2026-12-02T08:00:00Z")
    assert parse_utc_timestamp("2026-12-02T08:00:00") == epoch_ref
    assert parse_utc_timestamp(
        "2026-12-02T15:00:00+07:00"
    ) == pytest.approx(epoch_ref)
    assert parse_utc_timestamp(
        datetime(2026, 12, 2, 8, 0, 0)
    ) == pytest.approx(epoch_ref)
    vn_tz = timezone(timedelta(hours=7))
    assert parse_utc_timestamp(
        datetime(2026, 12, 2, 15, 0, 0, tzinfo=vn_tz)
    ) == pytest.approx(epoch_ref)
    assert parse_utc_timestamp(epoch_ref) == pytest.approx(epoch_ref)

    # Mốc 2026-12-02 15:00:00 UTC+7 == 08:00:00 UTC
    mono = _ManualClock(1000.0)
    wall = _ManualClock(epoch_ref)
    cache = LocalCache(tmp_path / "agent.db")
    tampers: list[ClockCheckResult] = []
    guard = ClockGuard(
        cache=cache,
        rollback_tolerance_sec=60.0,
        server_drift_threshold_sec=120.0,
        monotonic_clock=mono,
        wall_clock=wall,
        on_tamper=tampers.append,
    )

    # 1. Trẻ ở UTC+7, Cloud Server trả UTC (Z) -> offset ~ 0s, không lỗi
    sync_ok = guard.sync_server_time("2026-12-02T08:00:00Z")
    assert sync_ok.tampered is False
    assert sync_ok.lock_required is False
    assert guard.server_offset_seconds == pytest.approx(0.0)
    assert guard.effective_local_now(vn_tz).hour == 15

    # 2. Trôi qua 120s + nhiễu NTP nhỏ 30s (<= 60s) -> không báo giả
    mono.advance(120.0)
    wall.advance(90.0)
    res_ok = guard.check()
    assert res_ok.tampered is False
    assert guard.max_seen_utc >= epoch_ref + 120.0

    # 3. Trẻ chỉnh lùi đồng hồ Windows 3 giờ (-10,800s) để gian lận giờ chơi
    mono.advance(60.0)
    wall.advance(-10_800.0)
    tracker = TimeTracker(
        daily_limit_sec=600.0,
        idle_provider=lambda: 0.0,
        clock=mono,
    )
    locked_results: list[LockResult] = []
    locker = ScreenLocker(
        lock_fn=lambda: True,
        on_lock=locked_results.append,
    )

    with caplog.at_level(logging.WARNING, logger="OGK-ClockGuard"):
        res_tamper = guard.check()

    assert res_tamper.tampered is True
    assert res_tamper.lock_required is True
    assert res_tamper.rollback_seconds > 10_000.0
    assert res_tamper.effective_utc >= epoch_ref + 180.0
    assert "Clock tamper detected" in caplog.text
    assert len(tampers) == 1

    # Không tăng quota (TimeTracker độc lập với wall clock), khóa máy & log NT2
    assert tracker.remaining_seconds == pytest.approx(600.0)
    snap_before = TimeSnapshot(
        active_seconds=0.0,
        idle_seconds=0.0,
        idle_paused_seconds=0.0,
        is_idle=False,
        remaining_seconds=600.0,
        is_limit_exceeded=True,
    )
    assert locker.enforce_time_limit(
        snap_before, reason=res_tamper.reason
    ) is not None
    assert len(locked_results) == 1
    tamper_payload = res_tamper.to_event_payload()
    cache.enqueue_event(
        str(tamper_payload["event_type"]),
        str(tamper_payload["subject"]),
        duration_sec=0,
        timestamp=str(tamper_payload["timestamp"]),
    )
    assert cache.count_pending_events() == 1

    # 4. Giả lập khởi động lại máy sau khi lùi BIOS/Windows (-3 giờ):
    # instance mới nạp max_seen_utc từ SQLite vẫn phát hiện ngay khi check()
    guard_rebooted = ClockGuard(
        cache=cache,
        monotonic_clock=_ManualClock(5.0),
        wall_clock=wall,
    )
    res_reboot = guard_rebooted.check()
    assert res_reboot.tampered is True
    assert res_reboot.lock_required is True

    # 5. Đối chiếu nhịp tim Cloud UTC phát hiện máy trẻ đang chậm 3 giờ
    sync_behind = guard_rebooted.sync_server_time(epoch_ref + 180.0)
    assert sync_behind.tampered is True
    assert sync_behind.lock_required is True
    assert sync_behind.server_offset_seconds > 10_000.0
    # check() tiếp theo khi chưa chỉnh lại giờ vẫn báo lệch Server
    assert guard_rebooted.check().tampered is True

    # 6. Khi trẻ đẩy đồng hồ Windows tiến trước 3 giờ để qua mặt giới nghiêm
    wall_ahead = _ManualClock(epoch_ref + 10_800.0)
    guard_ahead = ClockGuard(
        cache=cache,
        monotonic_clock=_ManualClock(10.0),
        wall_clock=wall_ahead,
        on_tamper=tampers.append,
    )
    sync_ahead = guard_ahead.sync_server_time(epoch_ref)
    assert sync_ahead.tampered is True
    assert sync_ahead.server_offset_seconds == pytest.approx(-10_800.0)
    assert guard_ahead.max_seen_utc == pytest.approx(epoch_ref)
    assert len(tampers) == 2

    # 7. P1-01: Đồng hồ chậm 90s (<= ngưỡng Server 120s) không được khóa oan
    wall_slow = _ManualClock(epoch_ref - 90.0)
    mono_slow = _ManualClock(100.0)
    slow_cache = LocalCache(tmp_path / "slow.db")
    guard_slow = ClockGuard(
        cache=slow_cache,
        monotonic_clock=mono_slow,
        wall_clock=wall_slow,
        policy_tz=vn_tz,
        persist_interval_sec=15.0,
    )
    assert guard_slow.sync_server_time(epoch_ref).tampered is False
    mono_slow.advance(1.0)
    wall_slow.advance(1.0)
    assert guard_slow.check().tampered is False
    assert guard_slow.effective_local_now().hour == 15
    guard_slow.set_policy_timezone(timezone.utc)
    assert guard_slow.effective_local_now().hour == 8
    guard_slow.flush()

    # 8. P1-02: Lùi 3h rồi NTP tự sửa về giờ thật trước heartbeat kế tiếp
    # -> check() không đẩy vọt max_seen_utc (+3h) và sync_server_time thu hồi
    mono_rec = _ManualClock(500.0)
    wall_rec = _ManualClock(epoch_ref - 10_800.0)
    rec_cache = LocalCache(tmp_path / "recover.db")
    guard_rec = ClockGuard(
        cache=rec_cache, monotonic_clock=mono_rec, wall_clock=wall_rec
    )
    assert guard_rec.sync_server_time(epoch_ref).tampered is True
    # NTP sửa giờ về đúng epoch_ref + 5s trong khi server_offset cũ +10800s
    mono_rec.advance(5.0)
    wall_rec.now = epoch_ref + 5.0
    check_rec = guard_rec.check()
    assert check_rec.tampered is True
    assert guard_rec.max_seen_utc == pytest.approx(epoch_ref + 5.0)
    assert guard_rec.effective_utc_now().timestamp() == pytest.approx(
        epoch_ref + 5.0
    )
    # Nhịp tim kế tiếp khớp UTC thật -> hết tampered ngay lập tức
    sync_clean = guard_rec.sync_server_time(epoch_ref + 10.0)
    assert sync_clean.tampered is False
    assert guard_rec.check().tampered is False

    # 9. M6 (5.5): Chỉnh tiến đồng hồ +24h khi offline bị chặn,
    # không đẩy vọt effective_utc_now() hay max_seen_utc sang ngày mai.
    mono_fwd = _ManualClock(100.0)
    wall_fwd = _ManualClock(epoch_ref)
    fwd_cache = LocalCache(tmp_path / "forward.db")
    guard_fwd = ClockGuard(
        cache=fwd_cache,
        forward_jump_tolerance_sec=120.0,
        monotonic_clock=mono_fwd,
        wall_clock=wall_fwd,
    )
    mono_fwd.advance(1.0)
    wall_fwd.advance(86_400.0)
    res_fwd = guard_fwd.check()
    assert res_fwd.tampered is True
    assert res_fwd.lock_required is True
    assert "đẩy tiến" in res_fwd.reason
    assert guard_fwd.effective_utc_now().timestamp() == pytest.approx(
        epoch_ref + 1.0
    )
    assert guard_fwd.max_seen_utc == pytest.approx(epoch_ref + 1.0)

    wall_fwd.now = epoch_ref + 2.0
    mono_fwd.advance(1.0)
    assert guard_fwd.check().tampered is False

    mono_fwd.advance(1.0)
    wall_fwd.advance(86_400.0)
    assert guard_fwd.check().tampered is True
    assert guard_fwd.sync_server_time(wall_fwd.now).tampered is False
    assert guard_fwd.check().tampered is False
