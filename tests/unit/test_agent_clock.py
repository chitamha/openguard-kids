"""
Kiểm thử đơn vị cho Nhiệm vụ 02/12 của TV1 (F1, F5, M6, NT2, NT3):
- agent/core/clock_guard.py (Chống lùi giờ & lệch múi giờ Cloud UTC)
- agent/core/config.py (OGK_SERVER_URL Cloud/Local & mã hóa Windows DPAPI)
- agent/storage/local_cache.py (SQLite WAL offline & batch idempotency_key)
- agent/storage/acl_manager.py (Khóa ACL bằng icacls SID)
"""

from __future__ import annotations

import ctypes
from datetime import datetime, timedelta, timezone
import json
import logging
from pathlib import Path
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
    DATA_BLOB,
    DEFAULT_SERVER_URL,
    ENV_FAIL_MODE,
    ENV_SERVER_URL,
    AgentConfig,
    AgentConfigManager,
    build_ws_commands_url,
    dpapi_protect,
    dpapi_unprotect,
    extract_server_hostname,
    normalize_server_url,
)
from agent.core.time_tracker import TimeSnapshot, TimeTracker
from agent.enforcers.lock import LockResult, ScreenLocker
from agent.storage import acl_manager as acl_mod
from agent.storage.acl_manager import (
    SID_ADMINISTRATORS,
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
    with pytest.raises(ValueError, match="empty"):
        sanitize_subject_for_request("  ")
    with pytest.raises(ValueError, match="Cannot extract domain"):
        sanitize_subject_for_request("http:///no-host")

    cache = LocalCache(tmp_path / "agent.db")
    assert cache.db_path == tmp_path / "agent.db"
    assert cache.load_policy() is None
    assert cache.get_policy_version() == 0

    with pytest.raises(ValueError, match="non-negative"):
        cache.save_policy({"policy_version": -1})

    saved = cache.save_policy(
        {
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
    assert saved["policy_version"] == 4
    assert cache.get_policy_version() == 4
    loaded = cache.load_policy()
    assert loaded is not None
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
    with pytest.raises(ValueError, match="NT2"):
        cache.enqueue_event("web_blocked", "https://youtube.com/watch?v=123")

    assert cache.peek_pending_batch() is None
    with pytest.raises(ValueError, match="limit"):
        cache.peek_pending_batch(limit=0)

    ev1 = cache.enqueue_event(
        "web_blocked",
        "tiktok.com",
        extra_fields={"source": "dns_proxy"},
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

    # Lần peek lại khi mạng lỗi phải giữ nguyên đúng idempotency_key cũ
    batch_retry = cache.peek_pending_batch(limit=10)
    assert batch_retry is not None
    assert batch_retry[0] == batch_key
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
        "/grant:r",
        f"{SID_SYSTEM}:(OI)(CI)F",
        f"{SID_ADMINISTRATORS}:(OI)(CI)F",
    ]
    cmd_read = build_icacls_command(target_dir, allow_users_read=True)
    assert f"{SID_USERS}:(OI)(CI)R" in cmd_read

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

    # Phát hiện lỗi nếu Users được cấp quyền ghi/sửa (F/M/W)
    def _unsafe_runner(
        cmd: list[str], **_kwargs: Any
    ) -> subprocess.CompletedProcess[str]:
        stdout = f"{target_dir} BUILTIN\\Users:(OI)(CI)(F)\n"
        return subprocess.CompletedProcess(cmd, 0, stdout, "")

    assert (
        verify_directory_acl(target_dir, runner=_unsafe_runner, os_name="nt")
        is False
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

    for bad_url in ("", "ftp://ogk.example.com", "http://127.0.0.1/?a=1"):
        with pytest.raises(ValueError, match="OGK_SERVER_URL"):
            normalize_server_url(bad_url)

    with pytest.raises(ValueError, match="fail_mode"):
        AgentConfig(fail_mode="invalid_mode")

    cfg = AgentConfig(
        server_url="https://vps.openguard.vn",
        device_id="dev_vps_99",
        access_token="tok_123",
    )
    assert cfg.api_base_url == "https://vps.openguard.vn/api/v1"
    assert cfg.is_https is True
    assert cfg.is_enrolled is True
    assert cfg.server_hostname == "vps.openguard.vn"
    assert cfg.ws_commands_url().startswith("wss://vps.openguard.vn/ws/")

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

    monkeypatch.setattr(config_mod, "_get_windll", lambda: None)
    with pytest.raises(OSError, match="windll"):
        dpapi_protect(secret_bytes)
    with pytest.raises(OSError, match="windll"):
        dpapi_unprotect(cipher)

    # Lưu/nạp config.json với DPAPI + ghi đè biến môi trường OGK_SERVER_URL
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
        )
    )
    raw_disk = saved_path.read_text(encoding="utf-8")
    assert "access_secret_val" not in raw_disk
    assert "hmac_secret_val" not in raw_disk
    assert "dpapi:" in raw_disk

    reloaded = manager.load()
    assert reloaded.server_url == "https://cloud.ogk.vn"
    assert reloaded.access_token == "access_secret_val"
    assert reloaded.refresh_token == "refresh_secret_val"
    assert reloaded.hmac_secret == "hmac_secret_val"
    assert reloaded.fail_mode == "fail_closed"

    env_map[ENV_SERVER_URL] = "http://127.0.0.1:8000"
    env_map[ENV_FAIL_MODE] = "fail_open"
    overridden = manager.load()
    assert overridden.server_url == "http://127.0.0.1:8000"
    assert overridden.fail_mode == "fail_open"

    updated = manager.update_tokens(
        device_id="dev_11",
        access_token="new_acc",
        refresh_token="new_ref",
        hmac_secret="new_hmac",
    )
    assert updated.device_id == "dev_11"
    assert updated.access_token == "new_acc"

    # Xử lý dữ liệu legacy plaintext hoặc JSON hỏng
    raw_obj = json.loads(cfg_path.read_text(encoding="utf-8"))
    raw_obj["access_token"] = "legacy_plain"
    raw_obj["refresh_token"] = ""
    cfg_path.write_text(json.dumps(raw_obj), encoding="utf-8")
    legacy = manager.load()
    assert legacy.access_token == "legacy_plain"
    assert legacy.refresh_token is None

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
    with pytest.raises(ValueError, match="server_drift_threshold_sec"):
        ClockGuard(server_drift_threshold_sec=-1.0)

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
