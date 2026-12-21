"""
OpenGuard Kids - Giải mã và kiểm tra ma trận lịch tuần 7x48 (336-bit).
Phân hệ: agent/core/schedule_matrix.py (TV1 - Thức).

Tuân thủ:
- F1: Hỗ trợ giải mã chuỗi 336-bit dạng Base64 (42 byte) hoặc chuỗi
  nhị phân 336 ký tự ('0'/'1') theo API_SPECS.md thành lưới 7 ngày x
  48 block (mỗi block 30 phút).
- Kiểm tra khung giờ hiện tại theo giờ địa phương trong thời gian O(1)
  và tính số giây còn lại tới khung giờ giới nghiêm gần nhất.
"""

from __future__ import annotations

import base64
import binascii
from collections.abc import Sequence
from datetime import datetime

DAYS_PER_WEEK: int = 7
BLOCKS_PER_DAY: int = 48
BLOCK_MINUTES: int = 30
BLOCK_SECONDS: int = 1800
TOTAL_BITS: int = DAYS_PER_WEEK * BLOCKS_PER_DAY
PACKED_BYTE_LENGTH: int = TOTAL_BITS // 8


def time_to_slot(dt: datetime) -> tuple[int, int]:
    """Quy đổi thời điểm datetime thành cặp chỉ số (thứ, block_30_phút)."""
    # Thứ Hai = 0 .. Chủ Nhật = 6; mỗi ngày có 48 block (0..47)
    day_idx = dt.weekday()
    block_idx = (dt.hour * 2) + (1 if dt.minute >= BLOCK_MINUTES else 0)
    return day_idx, block_idx


def slot_to_bit_index(day_idx: int, block_idx: int) -> int:
    """Chuyển cặp (day_idx, block_idx) thành vị trí bit 0..335."""
    if not 0 <= day_idx < DAYS_PER_WEEK:
        raise ValueError(f"Invalid day index: {day_idx}")
    if not 0 <= block_idx < BLOCKS_PER_DAY:
        raise ValueError(f"Invalid block index: {block_idx}")
    return (day_idx * BLOCKS_PER_DAY) + block_idx


def decode_schedule_bits(encoded: str) -> str:
    """Giải mã ma trận lịch từ Base64 (42 byte) hoặc chuỗi 336-bit."""
    cleaned = encoded.strip()
    # Chấp nhận trực tiếp chuỗi 336 ký tự '0'/'1' theo docs/API_SPECS.md
    if len(cleaned) == TOTAL_BITS and set(cleaned) <= {"0", "1"}:
        return cleaned

    # Giải mã Base64 chuẩn (42 byte = 336 bit) khi Server nén nhị phân
    try:
        raw_bytes = base64.b64decode(cleaned, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Invalid schedule matrix encoding.") from exc

    if len(raw_bytes) != PACKED_BYTE_LENGTH:
        raise ValueError(
            "Decoded Base64 schedule must be 42 bytes (336 bits)."
        )
    return "".join(f"{byte:08b}" for byte in raw_bytes)


def encode_bits_to_base64(bitstring: str) -> str:
    """Đóng gói chuỗi 336 bit ('0'/'1') thành chuỗi Base64 42 byte."""
    cleaned = bitstring.strip()
    if len(cleaned) != TOTAL_BITS or not (set(cleaned) <= {"0", "1"}):
        raise ValueError("Bitstring must contain exactly 336 '0'/'1' chars.")

    raw_bytes = bytes(
        int(cleaned[idx:idx + 8], 2) for idx in range(0, TOTAL_BITS, 8)
    )
    return base64.b64encode(raw_bytes).decode("ascii")


class ScheduleMatrix:
    """Lưới ma trận lịch tuần 7x48 (True = cho phép, False = giới nghiêm)."""

    def __init__(self, grid: Sequence[Sequence[bool]]) -> None:
        """Khởi tạo ma trận bất biến 7 ngày x 48 block và kiểm tra kích cỡ."""
        if len(grid) != DAYS_PER_WEEK:
            raise ValueError("Schedule grid must have 7 day rows.")

        rows: list[tuple[bool, ...]] = []
        for row in grid:
            if len(row) != BLOCKS_PER_DAY:
                raise ValueError("Each schedule day must have 48 blocks.")
            rows.append(tuple(bool(cell) for cell in row))
        self._grid: tuple[tuple[bool, ...], ...] = tuple(rows)

    @classmethod
    def from_encoded(cls, encoded: str) -> ScheduleMatrix:
        """Tạo ScheduleMatrix từ chuỗi Base64 hoặc chuỗi 336 ký tự bit."""
        bits = decode_schedule_bits(encoded)
        grid = [
            [
                bits[slot_to_bit_index(day_idx, block_idx)] == "1"
                for block_idx in range(BLOCKS_PER_DAY)
            ]
            for day_idx in range(DAYS_PER_WEEK)
        ]
        return cls(grid)

    @classmethod
    def allow_all(cls) -> ScheduleMatrix:
        """Tạo ma trận cho phép sử dụng máy tính ở mọi khung giờ."""
        return cls.from_encoded("1" * TOTAL_BITS)

    @classmethod
    def block_all(cls) -> ScheduleMatrix:
        """Tạo ma trận chặn toàn bộ 336 khung giờ trong tuần."""
        return cls.from_encoded("0" * TOTAL_BITS)

    @property
    def grid(self) -> tuple[tuple[bool, ...], ...]:
        """Trả về lưới 7x48 dạng tuple lồng nhau bất biến."""
        return self._grid

    def to_bitstring(self) -> str:
        """Xuất ma trận 7x48 thành chuỗi 336 ký tự '0'/'1'."""
        return "".join(
            "1" if cell else "0" for row in self._grid for cell in row
        )

    def to_base64(self) -> str:
        """Xuất ma trận 7x48 thành chuỗi Base64 nén 42 byte."""
        return encode_bits_to_base64(self.to_bitstring())

    def is_slot_allowed(self, day_idx: int, block_idx: int) -> bool:
        """Kiểm tra một ô (thứ, block) cụ thể có được phép dùng hay không."""
        _ = slot_to_bit_index(day_idx, block_idx)
        return self._grid[day_idx][block_idx]

    def is_allowed_at(self, dt: datetime | None = None) -> bool:
        """Kiểm tra giờ hệ thống địa phương (hoặc dt) có được phép dùng."""
        # Nếu không truyền dt thì lấy đồng hồ địa phương của máy
        target = datetime.now().astimezone() if dt is None else dt
        day_idx, block_idx = time_to_slot(target)
        return self._grid[day_idx][block_idx]

    def seconds_until_curfew(self, dt: datetime | None = None) -> float | None:
        """Tính số giây còn lại tới block giới nghiêm ('0') gần nhất."""
        target = datetime.now().astimezone() if dt is None else dt
        day_idx, block_idx = time_to_slot(target)
        start_idx = slot_to_bit_index(day_idx, block_idx)

        # Nếu đang ở sẵn trong khung giờ giới nghiêm thì trả về 0.0 giây
        if not self._grid[day_idx][block_idx]:
            return 0.0

        # Duyệt vòng tròn tối đa 335 block kế tiếp (bao gồm qua tuần mới)
        for offset in range(1, TOTAL_BITS):
            idx = (start_idx + offset) % TOTAL_BITS
            d_idx, b_idx = divmod(idx, BLOCKS_PER_DAY)
            if not self._grid[d_idx][b_idx]:
                rem_in_block = (
                    ((29 - (target.minute % BLOCK_MINUTES)) * 60)
                    + (60 - target.second)
                    - (target.microsecond / 1_000_000.0)
                )
                return rem_in_block + ((offset - 1) * BLOCK_SECONDS)

        # Trả về None nếu toàn bộ 336 block trong tuần đều cho phép dùng
        return None
