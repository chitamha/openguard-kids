"""Gói cưỡng chế (Enforcers) của OpenGuard Kids Agent."""

# Xuất bộ chặn ứng dụng theo mã băm SHA-256 (PoC 1.1)
from agent.enforcers.app_blocker import (
    AppBlocker,
    ViolationRecord,
    compute_file_sha256,
    normalize_sha256,
)

# Xuất bộ khóa màn hình Win32 tức thì (PoC 1.2)
from agent.enforcers.lock import (
    MAX_LOCK_LATENCY_MS,
    LockResult,
    ScreenLocker,
    lock_workstation,
)

__all__ = [
    "AppBlocker",
    "LockResult",
    "MAX_LOCK_LATENCY_MS",
    "ScreenLocker",
    "ViolationRecord",
    "compute_file_sha256",
    "lock_workstation",
    "normalize_sha256",
]
