"""Gói lõi (Core) của OpenGuard Kids Agent."""

# Xuất bộ bảo vệ đồng hồ chống lùi giờ & cấu hình DPAPI (Deadline 02/12)
from agent.core.clock_guard import (
    DEFAULT_FORWARD_JUMP_TOLERANCE_SEC,
    DEFAULT_ROLLBACK_TOLERANCE_SEC,
    DEFAULT_SERVER_DRIFT_THRESHOLD_SEC,
    STATE_KEY_MAX_SEEN_UTC,
    ClockCheckResult,
    ClockGuard,
    parse_utc_timestamp,
)
from agent.core.config import (
    AESGCM_DPAPI_PREFIX,
    AESGCM_ENV_PREFIX,
    DEFAULT_OFFLINE_MAX_DAYS,
    DEFAULT_POLICY_TZ_OFFSET_HOURS,
    DEFAULT_SERVER_URL,
    ENV_FAIL_MODE,
    ENV_MASTER_KEY,
    ENV_OFFLINE_MAX_DAYS,
    ENV_POLICY_TZ_OFFSET,
    ENV_SERVER_URL,
    VALID_FAIL_MODES,
    AgentConfig,
    AgentConfigManager,
    build_ws_commands_url,
    dpapi_protect,
    dpapi_unprotect,
    extract_server_hostname,
    normalize_server_url,
)

# Xuất giải mã ma trận lịch tuần 7x48 (Deadline 28/11)
from agent.core.schedule_matrix import (
    BLOCKS_PER_DAY,
    BLOCK_MINUTES,
    BLOCK_SECONDS,
    DAYS_PER_WEEK,
    PACKED_BYTE_LENGTH,
    TOTAL_BITS,
    ScheduleMatrix,
    decode_schedule_bits,
    encode_bits_to_base64,
    slot_to_bit_index,
    time_to_slot,
)

# Xuất bộ đo thời gian sử dụng và trạng thái nhàn rỗi (PoC 1.2)
from agent.core.time_tracker import (
    DEFAULT_IDLE_THRESHOLD_SEC,
    LASTINPUTINFO,
    TimeSnapshot,
    TimeTracker,
    get_idle_seconds,
)

# Xuất bộ quản lý cảnh báo 10/5/1 phút và ân hạn 60 giây (Deadline 28/11)
from agent.core.warning import (
    DEFAULT_GRACE_PERIOD_SEC,
    DEFAULT_WARNING_MINUTES,
    WarningEvent,
    WarningManager,
)

__all__ = [
    "AESGCM_DPAPI_PREFIX",
    "AESGCM_ENV_PREFIX",
    "AgentConfig",
    "AgentConfigManager",
    "BLOCKS_PER_DAY",
    "BLOCK_MINUTES",
    "BLOCK_SECONDS",
    "ClockCheckResult",
    "ClockGuard",
    "DAYS_PER_WEEK",
    "DEFAULT_FORWARD_JUMP_TOLERANCE_SEC",
    "DEFAULT_GRACE_PERIOD_SEC",
    "DEFAULT_IDLE_THRESHOLD_SEC",
    "DEFAULT_OFFLINE_MAX_DAYS",
    "DEFAULT_POLICY_TZ_OFFSET_HOURS",
    "DEFAULT_ROLLBACK_TOLERANCE_SEC",
    "DEFAULT_SERVER_DRIFT_THRESHOLD_SEC",
    "DEFAULT_SERVER_URL",
    "DEFAULT_WARNING_MINUTES",
    "ENV_FAIL_MODE",
    "ENV_MASTER_KEY",
    "ENV_OFFLINE_MAX_DAYS",
    "ENV_POLICY_TZ_OFFSET",
    "ENV_SERVER_URL",
    "LASTINPUTINFO",
    "PACKED_BYTE_LENGTH",
    "STATE_KEY_MAX_SEEN_UTC",
    "ScheduleMatrix",
    "TOTAL_BITS",
    "TimeSnapshot",
    "TimeTracker",
    "VALID_FAIL_MODES",
    "WarningEvent",
    "WarningManager",
    "build_ws_commands_url",
    "decode_schedule_bits",
    "dpapi_protect",
    "dpapi_unprotect",
    "encode_bits_to_base64",
    "extract_server_hostname",
    "get_idle_seconds",
    "normalize_server_url",
    "parse_utc_timestamp",
    "slot_to_bit_index",
    "time_to_slot",
]
