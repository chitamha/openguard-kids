"""
Kiểm thử đơn vị cho PoC 1.1: Quét tiến trình & Băm SHA-256 chống đổi tên app.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import psutil  # type: ignore
import pytest

from agent.enforcers import app_blocker
from agent.enforcers.app_blocker import (
    AppBlocker,
    ViolationRecord,
    compute_file_sha256,
    normalize_sha256,
)


class _FakeProcess:
    """Đối tượng giả lập psutil.Process kèm thuộc tính dict .info."""

    def __init__(
        self,
        pid: int,
        name: str | None,
        exe: str | None,
        *,
        kill_error: Exception | None = None,
    ) -> None:
        """Khởi tạo tiến trình giả với PID, tên, đường dẫn và lỗi giả lập."""
        self.pid = pid
        self.info: dict[str, Any] = {
            "pid": pid,
            "name": name,
            "exe": exe,
        }
        self._kill_error = kill_error
        self.killed = False

    def kill(self) -> None:
        """Giả lập kết thúc tiến trình hoặc ném ngoại lệ psutil."""
        if self._kill_error is not None:
            raise self._kill_error
        self.killed = True


class _RaisingProcess:
    """Đối tượng giả lập tiến trình ném AccessDenied / NoSuchProcess."""

    def __init__(self, pid: int, exc: Exception) -> None:
        """Lưu PID và ngoại lệ sẽ ném khi truy vấn đường dẫn exe."""
        self.pid = pid
        self._exc = exc

    def name(self) -> str:
        """Trả về tên tiến trình hệ thống trước khi .exe() phát sinh lỗi."""
        return "csrss.exe"

    def exe(self) -> str:
        """Ném ngoại lệ psutil đã cấu hình."""
        raise self._exc


class _RealProcessHandle:
    """Lớp bọc mỏng quanh psutil.Process thật với đường dẫn exe chuẩn."""

    def __init__(self, proc: psutil.Process, exe_path: str) -> None:
        """Gắn tiến trình hệ điều hành thật cùng đường dẫn tệp thực thi."""
        self._proc = proc
        self.pid: int = proc.pid
        self._exe_path = exe_path

    def name(self) -> str:
        """Trả về tên thật của tiến trình trên hệ điều hành."""
        return str(self._proc.name())

    def exe(self) -> str:
        """Trả về đường dẫn tệp thực thi thật đã phân giải."""
        return self._exe_path

    def kill(self) -> None:
        """Kết thúc tiến trình thật trên hệ điều hành."""
        self._proc.kill()


def test_compute_file_sha256_streaming_and_validation(tmp_path: Path) -> None:
    """Kiểm tra tính đúng SHA-256 theo chunk và bắt lỗi chunk_size <= 0."""
    binary = tmp_path / "sample.exe"
    payload = b"OpenGuard-Kids-Binary-Payload-1234567890"
    binary.write_bytes(payload)
    expected = hashlib.sha256(payload).hexdigest().lower()

    assert compute_file_sha256(binary) == expected
    assert compute_file_sha256(binary, chunk_size=7) == expected

    with pytest.raises(ValueError, match="chunk_size"):
        compute_file_sha256(binary, chunk_size=0)


def test_normalize_sha256_valid_and_invalid() -> None:
    """Kiểm tra chuẩn hóa chuỗi hex hoa/khoảng trắng và từ chối mã sai."""
    raw = "  " + "AB" * 32 + "\n"
    assert normalize_sha256(raw) == "ab" * 32

    with pytest.raises(ValueError, match="Invalid SHA-256"):
        normalize_sha256("abc123")

    with pytest.raises(ValueError, match="Invalid SHA-256"):
        normalize_sha256("z" * 64)


def test_hash_cache_hits_and_invalidates_on_file_replace(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Kiểm tra cache SHA-256 dùng lại và tự tính lại khi tệp bị ghi đè."""
    exe_file = tmp_path / "target.exe"
    exe_file.write_bytes(b"original-legit-binary")

    calls = 0
    real_compute = app_blocker.compute_file_sha256

    def _counting_compute(file_path: str | Path) -> str:
        nonlocal calls
        calls += 1
        return real_compute(file_path)

    monkeypatch.setattr(app_blocker, "compute_file_sha256", _counting_compute)

    blocker = AppBlocker()
    first = blocker.get_file_sha256(exe_file)
    second = blocker.get_file_sha256(exe_file)
    assert first == second
    assert calls == 1

    # Trẻ ghi đè tệp hợp lệ bằng file game bị cấm (kích thước thay đổi)
    exe_file.write_bytes(b"overwritten-game-binary-with-different-size")
    third = blocker.get_file_sha256(exe_file)
    assert third != first
    assert calls == 2

    # Tệp không tồn tại trả về None mà không gây crash
    assert blocker.get_file_sha256(tmp_path / "missing.exe") is None


def test_detects_and_kills_renamed_blocked_app_100_percent(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Đổi tên lol.exe thành notepad.exe/word.exe vẫn bị chặn đúng 100%."""
    original_game = tmp_path / "lol.exe"
    original_game.write_bytes(b"MZ-FAKE-LEAGUE-OF-LEGENDS-BINARY-DATA")

    renamed_notepad = tmp_path / "notepad.exe"
    renamed_word = tmp_path / "baitap_word.exe"
    shutil.copyfile(original_game, renamed_notepad)
    shutil.copyfile(original_game, renamed_word)

    legit_app = tmp_path / "chrome.exe"
    legit_app.write_bytes(b"MZ-LEGIT-CHROME-BROWSER-BINARY-DATA")
    system_dir = tmp_path / "System32"
    system_dir.mkdir()
    lock_app = system_dir / "LockApp.exe"
    shutil.copyfile(original_game, lock_app)

    log_file = tmp_path / "logs" / "violations.jsonl"
    callback_records: list[ViolationRecord] = []

    blocker = AppBlocker(
        log_file=log_file,
        on_violation=callback_records.append,
        system_roots=[system_dir],
    )
    game_hash = blocker.add_blocked_executable(original_game)
    assert game_hash in blocker.blocked_hashes

    fake_procs = [
        _FakeProcess(1001, "notepad.exe", str(renamed_notepad)),
        _FakeProcess(1002, "baitap_word.exe", str(renamed_word)),
        _FakeProcess(1003, "chrome.exe", str(legit_app)),
        _FakeProcess(1004, "LockApp.exe", str(lock_app)),
    ]
    monkeypatch.setattr(psutil, "process_iter", lambda _attrs: fake_procs)

    with caplog.at_level(logging.WARNING, logger="OGK-AppBlocker"):
        violations = blocker.scan_once()

    assert len(violations) == 2
    assert fake_procs[0].killed is True
    assert fake_procs[1].killed is True
    assert fake_procs[2].killed is False
    assert fake_procs[3].killed is False

    # Kiểm tra tuân thủ NT2: subject chỉ chứa tên tệp, không lộ đường dẫn
    subjects = [rec.subject for rec in violations]
    assert subjects == ["notepad.exe", "baitap_word.exe"]
    for rec in violations:
        assert rec.sha256 == game_hash
        assert rec.killed is True
        assert rec.timestamp.endswith("Z")
        payload = rec.to_event_payload()
        assert payload["event_type"] == "app_blocked"
        assert payload["subject"] in ("notepad.exe", "baitap_word.exe")
        assert payload["sha256"] == game_hash
        assert payload["duration_sec"] == 0
        assert str(tmp_path) not in str(payload["subject"])

    # Kiểm tra callback, lịch sử trong RAM, drain_violations và tệp JSONL
    assert callback_records == violations
    assert len(blocker.violations) == 2
    assert len(blocker.drain_violations()) == 2
    assert blocker.violations == ()

    log_lines = log_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(log_lines) == 2
    first_entry = json.loads(log_lines[0])
    assert first_entry["subject"] == "notepad.exe"
    assert first_entry["killed"] is True
    assert "Blocked app detected" in caplog.text


def test_handles_system_process_exceptions_and_edge_cases(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Bỏ qua an toàn System/csrss AccessDenied, NoSuchProcess và tự PID."""
    blocked_exe = tmp_path / "blocked.exe"
    blocked_exe.write_bytes(b"BLOCKED-APP-BYTES")
    blocked_hash = compute_file_sha256(blocked_exe)

    with pytest.raises(ValueError, match="max_violations"):
        AppBlocker(max_violations=0)

    blocker = AppBlocker(max_violations=2)
    # Danh sách cấm rỗng phải thoát sớm mà không cần quét
    assert blocker.scan_once() == []

    blocker.add_blocked_hash(blocked_hash.upper())
    assert blocker.blocked_hashes == frozenset({blocked_hash})

    self_proc = _FakeProcess(os.getpid(), "python.exe", str(blocked_exe))
    denied_kill_proc = _FakeProcess(
        2001,
        "protected_game.exe",
        str(blocked_exe),
        kill_error=psutil.AccessDenied(pid=2001),
    )
    gone_kill_proc = _FakeProcess(
        2002,
        "fast_exit_game.exe",
        str(blocked_exe),
        kill_error=psutil.NoSuchProcess(pid=2002),
    )
    missing_bin_proc = _FakeProcess(
        2003,
        "vanished.exe",
        str(tmp_path / "does_not_exist.exe"),
    )

    fake_procs: list[Any] = [
        _FakeProcess(4, "System", None),
        _RaisingProcess(500, psutil.AccessDenied(pid=500)),
        _RaisingProcess(501, psutil.NoSuchProcess(pid=501)),
        self_proc,
        missing_bin_proc,
        denied_kill_proc,
        gone_kill_proc,
    ]
    monkeypatch.setattr(psutil, "process_iter", lambda _attrs: fake_procs)

    with caplog.at_level(logging.INFO, logger="OGK-AppBlocker"):
        violations = blocker.scan_once()

    assert self_proc.killed is False
    assert len(violations) == 2
    assert violations[0].pid == 2001
    assert violations[0].killed is False
    assert violations[1].pid == 2002
    assert violations[1].killed is False
    assert "AccessDenied terminating" in caplog.text
    assert "already exited before kill" in caplog.text


def test_real_os_subprocess_termination_by_sha256(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Kiểm thử diệt tiến trình con OS thật dựa trên mã SHA-256 thật."""
    python_bin = Path(sys.executable)
    blocker = AppBlocker()
    python_hash = blocker.add_blocked_executable(python_bin)

    with subprocess.Popen(
        [str(python_bin), "-c", "import time; time.sleep(30)"]
    ) as child:
        real_child = _RealProcessHandle(
            psutil.Process(child.pid),
            str(python_bin),
        )
        monkeypatch.setattr(
            psutil,
            "process_iter",
            lambda _attrs: [real_child],
        )
        violations = blocker.scan_once()
        return_code = child.wait(timeout=5)

    assert len(violations) == 1
    assert violations[0].pid == real_child.pid
    assert violations[0].sha256 == python_hash
    assert violations[0].killed is True
    assert return_code != 0


def test_monitor_loop_limits_stop_event_and_validation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Kiểm tra monitor() xác thực tham số, max_iterations và stop_event."""
    blocked_exe = tmp_path / "game.exe"
    blocked_exe.write_bytes(b"MONITOR-TEST-BINARY")

    stop_event = threading.Event()
    blocker = AppBlocker(on_violation=lambda _rec: stop_event.set())
    blocker.add_blocked_executable(blocked_exe)

    with pytest.raises(ValueError, match="interval_sec"):
        blocker.monitor(interval_sec=-1.0)

    monkeypatch.setattr(
        psutil,
        "process_iter",
        lambda _attrs: [_FakeProcess(3001, "game.exe", str(blocked_exe))],
    )

    # Nhánh chạy giới hạn max_iterations dùng time.sleep(0)
    recs_limited = blocker.monitor(interval_sec=0.0, max_iterations=2)
    assert len(recs_limited) == 2

    # Cờ stop_event được bật trong callback sẽ dừng ngay sau vòng đầu
    stop_event.clear()
    recs_stopped = blocker.monitor(interval_sec=0.01, stop_event=stop_event)
    assert len(recs_stopped) == 1
    assert stop_event.is_set()

    # Nếu stop_event đã bật sẵn thì thoát ngay với 0 lần quét
    recs_immediate = blocker.monitor(interval_sec=0.01, stop_event=stop_event)
    assert recs_immediate == []


def test_write_violation_log_handles_oserror_without_crashing_monitor(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Lỗi OSError khi ghi JSONL chỉ ghi log lỗi, không làm sập monitor()."""
    blocked_exe = tmp_path / "blocked_game.exe"
    blocked_exe.write_bytes(b"BLOCKED-BINARY-FOR-OSERROR-LOG-TEST")

    # Dùng thư mục sẵn có làm log_file để ép open(..., 'a') ném OSError
    unwritable_log_dir = tmp_path / "locked_log_dir"
    unwritable_log_dir.mkdir()

    blocker = AppBlocker(log_file=unwritable_log_dir)
    blocker.add_blocked_executable(blocked_exe)

    monkeypatch.setattr(
        psutil,
        "process_iter",
        lambda _attrs: [
            _FakeProcess(4001, "blocked_game.exe", str(blocked_exe))
        ],
    )

    with caplog.at_level(logging.ERROR, logger="OGK-AppBlocker"):
        records = blocker.monitor(interval_sec=0.0, max_iterations=2)

    assert len(records) == 2
    assert all(rec.killed is True for rec in records)
    assert len(blocker.violations) == 2
    assert "Failed to write violation log" in caplog.text


def test_app_blocker_thread_safety_concurrent_scan_update_and_drain(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Kiểm tra an toàn đa luồng khi quét, cập nhật tập cấm và drain log."""
    blocked_exe = tmp_path / "game_concurrent.exe"
    blocked_exe.write_bytes(b"CONCURRENT-BLOCKED-BINARY")
    extra_hash = "ab" * 32

    blocker = AppBlocker()
    game_hash = blocker.add_blocked_executable(blocked_exe)

    monkeypatch.setattr(
        psutil,
        "process_iter",
        lambda _attrs: [
            _FakeProcess(5001, "game_concurrent.exe", str(blocked_exe))
        ],
    )

    rounds = 20
    barrier = threading.Barrier(3)

    def _scanner_worker() -> int:
        """Luồng nền liên tục gọi scan_once() giống vòng lặp monitor."""
        barrier.wait()
        total = 0
        for _ in range(rounds):
            total += len(blocker.scan_once())
        return total

    def _updater_worker() -> None:
        """Luồng chính sách liên tục cập nhật và thêm mã băm cấm."""
        barrier.wait()
        for _ in range(rounds):
            blocker.update_blocked_hashes([game_hash])
            blocker.add_blocked_hash(extra_hash)

    def _drainer_worker() -> int:
        """Luồng đồng bộ liên tục đọc snapshot và rút bản ghi vi phạm."""
        barrier.wait()
        drained = 0
        for _ in range(rounds):
            _ = blocker.blocked_hashes
            _ = blocker.violations
            drained += len(blocker.drain_violations())
        return drained

    with ThreadPoolExecutor(max_workers=3) as executor:
        f_scan = executor.submit(_scanner_worker)
        f_update = executor.submit(_updater_worker)
        f_drain = executor.submit(_drainer_worker)
        scanned_count = f_scan.result()
        f_update.result()
        drained_count = f_drain.result()

    # Tổng bản ghi rút ra + còn lại phải khớp tuyệt đối với số lần phát hiện
    remaining_count = len(blocker.drain_violations())
    assert scanned_count == rounds
    assert drained_count + remaining_count == scanned_count
