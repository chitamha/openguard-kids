"""Gói cưỡng chế (Enforcers) của OpenGuard Kids Agent."""

# Xuất bộ chặn ứng dụng theo mã băm SHA-256 (PoC 1.1)
from agent.enforcers.app_blocker import (
    AppBlocker,
    ViolationRecord,
    compute_file_sha256,
    normalize_sha256,
)

# Xuất bộ chặn Canary Domain & DoH Resolver (PoC 2)
from agent.enforcers.doh_blocker import (
    DEFAULT_CANARY_DOMAINS,
    DEFAULT_DOH_RESOLVERS,
    DoHBlocker,
)

# Xuất bộ khóa màn hình Win32 tức thì (PoC 1.2)
from agent.enforcers.lock import (
    MAX_LOCK_LATENCY_MS,
    LockResult,
    ScreenLocker,
    lock_workstation,
)

__all__ = [
    "DEFAULT_CANARY_DOMAINS",
    "DEFAULT_DOH_RESOLVERS",
    "MAX_LOCK_LATENCY_MS",
    "AppBlocker",
    "DoHBlocker",
    "LockResult",
    "ScreenLocker",
    "ViolationRecord",
    "compute_file_sha256",
    "lock_workstation",
    "normalize_sha256",
]
