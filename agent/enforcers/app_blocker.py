"""
OpenGuard Kids - Bộ chặn ứng dụng theo mã băm nhị phân SHA-256 (PoC 1.1).
Phân hệ: agent/enforcers/app_blocker.py (TV1 - Thức).

Tuân thủ:
- F2: Nhận diện và cưỡng chế đóng ứng dụng cấm theo mã băm SHA-256 của
  tệp thực thi (.exe), chống qua mặt bằng cách đổi tên file
  (ví dụ: lol.exe -> notepad.exe).
- NT2: Tối thiểu hóa dữ liệu - chỉ ghi nhận tên tệp (basename), mã băm
  SHA-256, PID và timestamp UTC; tuyệt đối không lưu tiêu đề cửa sổ hay
  dữ liệu gõ phím.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import sys
import threading
import time
from collections import deque
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psutil  # type: ignore

logger = logging.getLogger("OGK-AppBlocker")

# Kích thước khối đọc 64 KB giúp băm file .exe lớn mà không tốn RAM
DEFAULT_CHUNK_SIZE = 65536
DEFAULT_MAX_VIOLATIONS = 500
_HEX_CHARS = frozenset("0123456789abcdef")


def _utc_now_iso() -> str:
    """Trả về mốc thời gian UTC hiện tại theo chuẩn ISO 8601 đuôi 'Z'."""
    return (
        datetime.now(UTC)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def normalize_sha256(value: str) -> str:
    """Chuẩn hóa về chữ thường và kiểm tra tính hợp lệ của chuỗi SHA-256."""
    cleaned = value.strip().lower()
    if len(cleaned) != 64 or any(ch not in _HEX_CHARS for ch in cleaned):
        raise ValueError(f"Invalid SHA-256 hash: {value!r}")
    return cleaned


def compute_file_sha256(
    file_path: str | Path,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> str:
    """Tính mã băm SHA-256 (hex thường) của tệp nhị phân theo từng khối."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer.")

    hasher = hashlib.sha256()
    # Đọc nhị phân từng khối 64 KB bên trong with để tránh rò rỉ file
    with open(file_path, "rb") as file_obj:
        while True:
            chunk = file_obj.read(chunk_size)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest().lower()


def _extract_process_info(proc: Any) -> tuple[int, str, str] | None:
    """Trích xuất an toàn (pid, name, exe_path) từ đối tượng psutil."""
    # Bắt AccessDenied / NoSuchProcess để bỏ qua tiến trình hệ thống
    # (System, csrss.exe) hoặc tiến trình vừa thoát giữa chừng
    try:
        info = getattr(proc, "info", None)
        if isinstance(info, dict):
            pid = info.get("pid")
            name = info.get("name") or ""
            exe_path = info.get("exe") or ""
        else:
            pid = proc.pid
            name = proc.name() or ""
            exe_path = proc.exe() or ""
    except (psutil.AccessDenied, psutil.NoSuchProcess):
        return None

    if pid is None or not exe_path:
        return None
    return int(pid), str(name), str(exe_path)


@dataclass(frozen=True)
class ViolationRecord:
    """Bản ghi vi phạm tuân thủ NT2 khi phát hiện ứng dụng cấm."""

    subject: str
    sha256: str
    pid: int
    timestamp: str
    killed: bool
    event_type: str = "app_blocked"

    def to_event_payload(self) -> dict[str, object]:
        """Xuất dict sự kiện chuẩn NT2 khớp API /api/v1/events/batch."""
        return {
            "event_type": self.event_type,
            "subject": self.subject,
            "sha256": self.sha256,
            "duration_sec": 0,
            "timestamp": self.timestamp,
        }


class AppBlocker:
    """Quét tiến trình đang chạy và kết thúc ứng dụng trùng mã SHA-256."""

    def __init__(
        self,
        blocked_hashes: Iterable[str] = (),
        *,
        mode: str = "blocklist",
        system_roots: Iterable[str | Path] | None = None,
        log_file: str | Path | None = None,
        on_violation: Callable[[ViolationRecord], None] | None = None,
        skip_self: bool = True,
        max_violations: int = DEFAULT_MAX_VIOLATIONS,
    ) -> None:
        """Khởi tạo bộ chặn ứng dụng với tập mã băm và tùy chọn ghi log."""
        if max_violations <= 0:
            raise ValueError("max_violations must be positive.")
        if mode not in ("blocklist", "allowlist"):
            raise ValueError("mode must be 'blocklist' or 'allowlist'.")
        # Khóa đồng bộ đa luồng bảo vệ tập cấm, cache SHA-256 và danh sách log
        self._lock = threading.RLock()
        self._mode: str = mode
        self._blocked_hashes: set[str] = set()
        self._blocked_names: set[str] = set()
        self._dynamic_blocked_names: set[str] = set()
        self._allowed_hashes: set[str] = set()
        self._allowed_names: set[str] = set()
        self._allowed_pairs: set[tuple[str, str]] = set()
        if system_roots is None:
            win_root = os.environ.get("SystemRoot", r"C:\Windows")
            raw_roots: list[str | Path] = [win_root, sys.executable]
        else:
            raw_roots = list(system_roots)
        self._system_roots: tuple[str, ...] = tuple(
            os.path.normcase(os.path.abspath(str(p)))
            for p in raw_roots
            if str(p).strip()
        )
        self.update_blocked_hashes(blocked_hashes)
        self._log_file: Path | None = (
            Path(log_file) if log_file is not None else None
        )
        self._on_violation = on_violation
        self._skip_self = skip_self
        # Cache ánh xạ đường dẫn chuẩn hóa -> (mtime_ns, file_size, sha256)
        self._hash_cache: dict[str, tuple[int, int, str]] = {}
        self._violations: deque[ViolationRecord] = deque(
            maxlen=max_violations
        )

    @property
    def mode(self) -> str:
        """Trả về chế độ kiểm soát ứng dụng ('blocklist' hoặc 'allowlist')."""
        with self._lock:
            return self._mode

    @property
    def blocked_hashes(self) -> frozenset[str]:
        """Trả về bản sao bất biến của tập mã băm SHA-256 đang bị cấm."""
        with self._lock:
            return frozenset(self._blocked_hashes)

    @property
    def violations(self) -> tuple[ViolationRecord, ...]:
        """Trả về lịch sử các vi phạm đã ghi nhận trong bộ nhớ."""
        with self._lock:
            return tuple(self._violations)

    def configure_policy(
        self,
        *,
        mode: str = "blocklist",
        blocked_hashes: Iterable[str] = (),
        app_rules: Iterable[Mapping[str, Any]] = (),
    ) -> None:
        """Cập nhật đồng bộ chế độ cho phép/chặn, tên tiến trình & SHA-256."""
        cleaned_mode = mode.strip().lower()
        if cleaned_mode not in ("blocklist", "allowlist"):
            raise ValueError(f"Unsupported app_control_mode: {mode!r}")

        blk_hashes = {normalize_sha256(h) for h in blocked_hashes}
        blk_names: set[str] = set()
        allow_hashes: set[str] = set()
        allow_names: set[str] = set()
        allow_pairs: set[tuple[str, str]] = set()

        for rule in app_rules:
            r_name = os.path.basename(str(rule.get("name") or "")).strip()
            r_name_low = r_name.lower()
            raw_sha = rule.get("sha256")
            r_sha = (
                normalize_sha256(str(raw_sha))
                if raw_sha and str(raw_sha).strip()
                else ""
            )
            r_mode = str(rule.get("mode") or "block").strip().lower()
            if r_mode == "allow":
                if r_name_low and r_sha:
                    allow_pairs.add((r_name_low, r_sha))
                elif r_sha:
                    allow_hashes.add(r_sha)
                elif r_name_low:
                    allow_names.add(r_name_low)
            else:
                if r_sha:
                    blk_hashes.add(r_sha)
                if r_name_low:
                    blk_names.add(r_name_low)

        with self._lock:
            self._mode = cleaned_mode
            self._blocked_hashes = blk_hashes
            self._blocked_names = blk_names
            self._allowed_hashes = allow_hashes
            self._allowed_names = allow_names
            self._allowed_pairs = allow_pairs

    def _is_system_exempt(self, exe_path: str) -> bool:
        norm = os.path.normcase(os.path.abspath(exe_path))
        for root in self._system_roots:
            if norm == root or norm.startswith(root + os.sep):
                return True
        return False

    def set_dynamic_blocked_names(self, names: Iterable[str]) -> None:
        """Cập nhật tập ứng dụng tạm chặn do vượt ngân sách nhóm (độc lập)."""
        normalized = {
            os.path.basename(str(n).strip()).lower()
            for n in names
            if str(n).strip()
        }
        with self._lock:
            self._dynamic_blocked_names = normalized

    def update_blocked_hashes(self, blocked_hashes: Iterable[str]) -> None:
        """Thay thế toàn bộ tập SHA-256 cấm bằng các mã đã chuẩn hóa."""
        normalized = {
            normalize_sha256(file_hash) for file_hash in blocked_hashes
        }
        with self._lock:
            self._blocked_hashes = normalized

    def add_blocked_hash(self, file_hash: str) -> None:
        """Thêm một mã băm SHA-256 đơn lẻ vào danh sách cấm."""
        normalized = normalize_sha256(file_hash)
        with self._lock:
            self._blocked_hashes.add(normalized)

    def add_blocked_executable(self, file_path: str | Path) -> str:
        """Băm một tệp thực thi .exe và đưa mã SHA-256 vào danh sách cấm."""
        digest = compute_file_sha256(file_path)
        with self._lock:
            self._blocked_hashes.add(digest)
        return digest

    def drain_violations(self) -> list[ViolationRecord]:
        """Lấy toàn bộ vi phạm đang chờ và xóa bộ đệm một cách nguyên tử."""
        with self._lock:
            pending = list(self._violations)
            self._violations.clear()
            return pending

    def get_file_sha256(self, file_path: str | Path) -> str | None:
        """Lấy SHA-256 từ cache hoặc tính lại nếu tệp thay đổi."""
        path_str = os.path.normcase(os.path.abspath(str(file_path)))
        try:
            stat_result = os.stat(file_path)
            mtime_ns = stat_result.st_mtime_ns
            file_size = stat_result.st_size
            # Cache theo (mtime_ns, file_size) để tránh đọc ổ cứng liên tục;
            # nếu tệp bị ghi đè nội dung thì tự động tính lại SHA-256
            with self._lock:
                cached = self._hash_cache.get(path_str)
            if (
                cached is not None
                and cached[0] == mtime_ns
                and cached[1] == file_size
            ):
                return cached[2]

            digest = compute_file_sha256(file_path)
            with self._lock:
                self._hash_cache[path_str] = (mtime_ns, file_size, digest)
            return digest
        except OSError:
            return None

    def scan_once(self) -> list[ViolationRecord]:
        """Quét một lượt các tiến trình đang chạy và diệt ứng dụng vi phạm."""
        with self._lock:
            mode = self._mode
            blocked_snapshot = frozenset(self._blocked_hashes)
            blocked_names = frozenset(self._blocked_names)
            dynamic_names = frozenset(self._dynamic_blocked_names)
            allowed_hashes = frozenset(self._allowed_hashes)
            allowed_names = frozenset(self._allowed_names)
            allowed_pairs = frozenset(self._allowed_pairs)

        if (
            mode == "blocklist"
            and not blocked_snapshot
            and not blocked_names
            and not dynamic_names
        ):
            return []

        current_pid = os.getpid()
        found: list[ViolationRecord] = []
        need_eager_hash = (
            mode == "allowlist"
            or bool(blocked_snapshot)
            or bool(allowed_hashes)
            or bool(allowed_pairs)
        )

        for proc in psutil.process_iter(["pid", "name", "exe"]):
            extracted = _extract_process_info(proc)
            if extracted is None:
                continue

            pid, proc_name, exe_path = extracted
            # Bỏ qua PID của chính tiến trình Agent để không tự kết thúc
            if self._skip_self and pid == current_pid:
                continue
            binary = os.path.basename(exe_path).casefold()
            # Leave Windows sign-in and its native lock screen available.
            if binary in {
                "winlogon.exe",
                "logonui.exe",
                "lockapp.exe",
                "credentialuibroker.exe",
            } and self._is_system_exempt(exe_path):
                continue

            names = {
                os.path.basename(exe_path).strip().lower(),
                proc_name.strip().lower(),
            } - {""}
            if not need_eager_hash:
                dyn_hit = bool(names & dynamic_names)
                name_hit = bool(
                    (names & blocked_names) and not (names & allowed_names)
                )
                if not name_hit and not dyn_hit:
                    continue
                file_hash = self.get_file_sha256(exe_path)
                if file_hash is None:
                    continue
            else:
                file_hash = self.get_file_sha256(exe_path)
                pair_ok = bool(
                    file_hash
                    and any((n, file_hash) in allowed_pairs for n in names)
                )
                hash_ok = bool(file_hash and file_hash in allowed_hashes)
                name_ok = bool(names & allowed_names)

                if mode == "blocklist":
                    dyn_hit = bool(names & dynamic_names)
                    if (pair_ok or hash_ok) and not dyn_hit:
                        continue
                    hash_hit = bool(
                        file_hash and file_hash in blocked_snapshot
                    )
                    name_hit = bool((names & blocked_names) and not name_ok)
                    if not hash_hit and not name_hit and not dyn_hit:
                        continue
                    if file_hash is None:
                        continue
                else:
                    hash_hit = bool(
                        file_hash and file_hash in blocked_snapshot
                    )
                    name_hit = bool(names & (blocked_names | dynamic_names))
                    if not hash_hit and not name_hit:
                        if pair_ok or hash_ok or name_ok:
                            continue
                        if self._is_system_exempt(exe_path):
                            continue
                    if file_hash is None:
                        continue

            record = self._enforce_process(
                proc=proc,
                pid=pid,
                proc_name=proc_name,
                exe_path=exe_path,
                file_hash=file_hash,
            )
            found.append(record)

        return found

    def _enforce_process(
        self,
        *,
        proc: Any,
        pid: int,
        proc_name: str,
        exe_path: str,
        file_hash: str,
    ) -> ViolationRecord:
        """Kết thúc tiến trình vi phạm và lưu bản ghi sự kiện chuẩn NT2."""
        # Chỉ giữ tên tệp gốc (basename) theo NT2, loại bỏ đường dẫn đầy đủ
        subject = os.path.basename(exe_path) or proc_name
        killed = False
        try:
            proc.kill()
            killed = True
        except psutil.NoSuchProcess:
            logger.info(
                "Process pid=%s (%s) already exited before kill.",
                pid,
                subject,
            )
        except psutil.AccessDenied:
            logger.warning(
                "AccessDenied terminating blocked pid=%s (%s).",
                pid,
                subject,
            )

        record = ViolationRecord(
            subject=subject,
            sha256=file_hash,
            pid=pid,
            timestamp=_utc_now_iso(),
            killed=killed,
        )
        with self._lock:
            self._violations.append(record)
        logger.warning(
            "Blocked app detected: subject=%s pid=%s sha256=%s killed=%s",
            record.subject,
            record.pid,
            record.sha256,
            record.killed,
        )
        self._write_violation_log(record)
        # Gọi callback ngoài khóa để tránh deadlock khi callback đọc lại state
        if self._on_violation is not None:
            self._on_violation(record)
        return record

    def _write_violation_log(self, record: ViolationRecord) -> None:
        """Ghi nối tiếp bản ghi vi phạm dạng JSONL và bắt OSError an toàn."""
        if self._log_file is None:
            return
        entry = record.to_event_payload()
        entry["pid"] = record.pid
        entry["killed"] = record.killed
        line = json.dumps(entry, ensure_ascii=False) + "\n"
        # Bắt OSError (file log bị khóa hoặc lỗi quyền ghi trên Windows)
        # để không làm sập vòng lặp giám sát monitor()
        try:
            with self._lock:
                self._log_file.parent.mkdir(parents=True, exist_ok=True)
                with open(self._log_file, "a", encoding="utf-8") as log_handle:
                    log_handle.write(line)
        except OSError as exc:
            logger.error(
                "Failed to write violation log to %s: %s",
                self._log_file,
                exc,
            )

    def monitor(
        self,
        interval_sec: float = 2.0,
        *,
        stop_event: threading.Event | None = None,
        max_iterations: int | None = None,
    ) -> list[ViolationRecord]:
        """Lặp quét tiến trình định kỳ cho đến khi dừng hoặc đủ số vòng."""
        if interval_sec < 0:
            raise ValueError("interval_sec must be non-negative.")

        collected: list[ViolationRecord] = []
        iterations = 0
        while True:
            if stop_event is not None and stop_event.is_set():
                break
            collected.extend(self.scan_once())
            iterations += 1
            if max_iterations is not None and iterations >= max_iterations:
                break
            # Dùng stop_event.wait để vòng lặp thoát tức thì khi Service tắt
            if stop_event is not None:
                stop_event.wait(interval_sec)
            else:
                time.sleep(interval_sec)
        return collected
