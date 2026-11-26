"""Gói lõi (Core) của OpenGuard Kids Agent."""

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
    "BLOCKS_PER_DAY",
    "BLOCK_MINUTES",
    "BLOCK_SECONDS",
    "DAYS_PER_WEEK",
    "DEFAULT_GRACE_PERIOD_SEC",
    "DEFAULT_IDLE_THRESHOLD_SEC",
    "DEFAULT_WARNING_MINUTES",
    "LASTINPUTINFO",
    "PACKED_BYTE_LENGTH",
    "ScheduleMatrix",
    "TOTAL_BITS",
    "TimeSnapshot",
    "TimeTracker",
    "WarningEvent",
    "WarningManager",
    "decode_schedule_bits",
    "encode_bits_to_base64",
    "get_idle_seconds",
    "slot_to_bit_index",
    "time_to_slot",
]
