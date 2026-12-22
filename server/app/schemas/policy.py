"""
Các schema Pydantic và tiện ích nén/giải nén ma trận 7x48 (336-bit) cho:
- CRUD hồ sơ trẻ em
- Quản lý chính sách sử dụng (Quota ngày thường/cuối tuần, Schedule Matrix)
- Ký và kiểm chứng HMAC-SHA256, nhật ký kiểm toán NT5
"""

import base64
import binascii
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

from server.app.core.security import normalize_sha256_hex

DAYS_PER_WEEK = 7
BLOCKS_PER_DAY = 48
TOTAL_SCHEDULE_BITS = DAYS_PER_WEEK * BLOCKS_PER_DAY
PACKED_SCHEDULE_BYTES = TOTAL_SCHEDULE_BITS // 8


def _grid_to_bitstring(grid: Sequence[Sequence[bool | int]]) -> str:
    if len(grid) != DAYS_PER_WEEK:
        raise ValueError("Schedule matrix grid must have exactly 7 day rows.")

    bits: list[str] = []
    for row in grid:
        if isinstance(row, (str, bytes)) or len(row) != BLOCKS_PER_DAY:
            raise ValueError(
                "Each schedule day row must have exactly 48 blocks."
            )
        for cell in row:
            if isinstance(cell, bool):
                bits.append("1" if cell else "0")
            elif isinstance(cell, int) and cell in (0, 1):
                bits.append(str(cell))
            else:
                raise ValueError(
                    "Schedule matrix cells must be boolean or 0/1."
                )
    return "".join(bits)


def normalize_schedule_bitstring(
    value: str | Sequence[Sequence[bool | int]],
) -> str:
    """Chuẩn hóa bitstring 336 ký tự, Base64 42 byte hoặc lưới 7x48."""
    if isinstance(value, str):
        cleaned = value.strip()
        if len(cleaned) == TOTAL_SCHEDULE_BITS and set(cleaned) <= {"0", "1"}:
            return cleaned
        try:
            raw_bytes = base64.b64decode(cleaned, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError(
                "Schedule matrix must be 336 bits or valid 42-byte Base64."
            ) from exc
        if len(raw_bytes) != PACKED_SCHEDULE_BYTES:
            raise ValueError(
                "Decoded Base64 schedule matrix must be 42 bytes (336 bits)."
            )
        return "".join(f"{byte:08b}" for byte in raw_bytes)

    if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
        return _grid_to_bitstring(value)
    raise ValueError("Unsupported schedule matrix format.")


def compress_schedule_matrix(
    matrix: str | Sequence[Sequence[bool | int]],
) -> str:
    """Nén ma trận lịch 7x48 (336-bit) thành chuỗi Base64 42 byte."""
    bitstring = normalize_schedule_bitstring(matrix)
    raw_bytes = bytes(
        int(bitstring[idx:idx + 8], 2)
        for idx in range(0, TOTAL_SCHEDULE_BITS, 8)
    )
    return base64.b64encode(raw_bytes).decode("ascii")


def decompress_schedule_matrix(encoded: str) -> list[list[bool]]:
    """Giải nén chuỗi Base64 42 byte hoặc bitstring 336-bit thành lưới 7x48."""
    bitstring = normalize_schedule_bitstring(encoded)
    return [
        [
            bitstring[(day_idx * BLOCKS_PER_DAY) + block_idx] == "1"
            for block_idx in range(BLOCKS_PER_DAY)
        ]
        for day_idx in range(DAYS_PER_WEEK)
    ]


def build_policy_signing_payload(
    *,
    child_id: int,
    policy_version: int,
    daily_limit_minutes: int,
    weekend_limit_minutes: int,
    schedule_matrix: str,
    blocked_app_hashes: list[str],
    safesearch_enforced: bool,
    blocked_domains: list[str] | None = None,
    whitelist_domains: list[str] | None = None,
    quota_limited_domains: list[str] | None = None,
    schedule_limited_domains: list[str] | None = None,
    app_control_mode: str = "blocklist",
    app_rules: Sequence[Mapping[str, Any]] | None = None,
    app_group_budgets: Sequence[Mapping[str, Any]] | None = None,
    url_filter_rules: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Tạo cấu trúc dữ liệu chuẩn để ký và xác minh HMAC-SHA256."""
    payload: dict[str, Any] = {
        "child_id": child_id,
        "policy_version": policy_version,
        "daily_limit_minutes": daily_limit_minutes,
        "weekend_limit_minutes": weekend_limit_minutes,
        "schedule_matrix": schedule_matrix,
        "blocked_app_hashes": list(blocked_app_hashes),
        "blocked_domains": (
            list(blocked_domains) if blocked_domains is not None else []
        ),
        "whitelist_domains": (
            list(whitelist_domains) if whitelist_domains is not None else []
        ),
        "quota_limited_domains": (
            list(quota_limited_domains)
            if quota_limited_domains is not None
            else []
        ),
        "schedule_limited_domains": (
            list(schedule_limited_domains)
            if schedule_limited_domains is not None
            else []
        ),
        "safesearch_enforced": safesearch_enforced,
    }
    clean_mode = (app_control_mode or "blocklist").strip().lower()
    canon_rules = [
        {
            "name": str(r.get("name") or "").strip().lower(),
            "sha256": (
                str(r.get("sha256")).strip().lower()
                if r.get("sha256")
                else None
            ),
            "mode": str(r.get("mode") or "block").strip().lower(),
        }
        for r in (app_rules or ())
    ]
    if clean_mode != "blocklist" or canon_rules:
        payload["app_control_mode"] = clean_mode
        payload["app_rules"] = canon_rules
    canon_budgets = [
        {
            "group_name": str(b.get("group_name") or "").strip().lower(),
            "label": str(b.get("label") or "").strip(),
            "daily_limit_minutes": (
                int(b["daily_limit_minutes"])
                if b.get("daily_limit_minutes") is not None
                else None
            ),
            "apps": sorted(
                {
                    str(a).strip().lower()
                    for a in (b.get("apps") or ())
                    if str(a).strip()
                }
            ),
        }
        for b in (app_group_budgets or ())
    ]
    if canon_budgets:
        payload["app_group_budgets"] = canon_budgets
    canon_url_rules = [
        {
            "host": str(u.get("host") or "").strip().lower().rstrip("."),
            "path_prefix": str(u.get("path_prefix") or "/").strip(),
        }
        for u in (url_filter_rules or ())
    ]
    if canon_url_rules:
        payload["url_filter_rules"] = canon_url_rules
    return payload


def _validate_non_blank_name(value: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValueError("Tên hồ sơ trẻ không được để trống.")
    return cleaned


class ChildCreateRequest(BaseModel):
    """Dữ liệu đầu vào khi tạo mới hồ sơ trẻ em."""

    name: str = Field(..., min_length=1, max_length=100)
    age: int = Field(..., ge=1, le=18)
    auto_seed_domains: bool = False

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        return _validate_non_blank_name(value)


class ChildUpdateRequest(BaseModel):
    """Dữ liệu cập nhật hồ sơ trẻ em."""

    name: str | None = Field(default=None, min_length=1, max_length=100)
    age: int | None = Field(default=None, ge=1, le=18)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_non_blank_name(value)


class ChildResponse(BaseModel):
    """Thông tin hồ sơ trẻ em trả về cho phụ huynh."""

    id: int
    parent_id: int
    name: str
    age: int
    parent_break_until: datetime | None = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class AppGroupBudgetItem(BaseModel):
    """Ngân sách thời gian độc lập theo nhóm ứng dụng (vd: học tập/game)."""

    group_name: str = Field(..., min_length=1, max_length=64)
    label: str = Field(default="", max_length=100)
    daily_limit_minutes: int | None = Field(default=None, ge=0, le=1440)
    apps: list[str] = Field(default_factory=list, max_length=100)

    @field_validator("group_name")
    @classmethod
    def validate_group_name(cls, value: str) -> str:
        cleaned = value.strip().lower().replace(" ", "_")
        if not cleaned or any(
            ch in cleaned for ch in ("/", "\\", ":", "?", "*", "\x00")
        ):
            raise ValueError("Tên nhóm ứng dụng không hợp lệ.")
        return cleaned

    @field_validator("label")
    @classmethod
    def strip_label(cls, value: str) -> str:
        return value.strip()

    @field_validator("apps")
    @classmethod
    def validate_apps(cls, value: list[str]) -> list[str]:
        cleaned_list: list[str] = []
        seen: set[str] = set()
        for raw in value:
            name = str(raw).strip().lower()
            if not name:
                continue
            if any(ch in name for ch in ("/", "\\", ":", "?", "*", "\x00")):
                raise ValueError(
                    "Danh sách ứng dụng chỉ được gồm tên tệp thực thi."
                )
            if name not in seen:
                seen.add(name)
                cleaned_list.append(name)
        return cleaned_list


class UrlFilterRuleItem(BaseModel):
    """Quy tắc lọc đường dẫn URL cho HTTP/HTTPS proxy cục bộ."""

    host: str = Field(..., min_length=1, max_length=253)
    path_prefix: str = Field(default="/", min_length=1, max_length=255)
    notes: str = Field(default="", max_length=255)

    @field_validator("host")
    @classmethod
    def validate_host(cls, value: str) -> str:
        cleaned = value.strip().lower().rstrip(".")
        if (
            not cleaned
            or "://" in cleaned
            or "/" in cleaned
            or "?" in cleaned
            or " " in cleaned
        ):
            raise ValueError("host phải là tên miền hoặc wildcard *.domain.")
        return cleaned

    @field_validator("path_prefix")
    @classmethod
    def validate_path_prefix(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or " " in cleaned or "\r" in cleaned or "\n" in cleaned:
            raise ValueError("path_prefix không hợp lệ.")
        if not cleaned.startswith("/"):
            cleaned = "/" + cleaned
        return cleaned

    @field_validator("notes")
    @classmethod
    def strip_notes(cls, value: str) -> str:
        return value.strip()


class ParentBreakRequest(BaseModel):
    """Bật chế độ tạm nghỉ của phụ huynh (mặc định 120 phút = 2 giờ)."""

    duration_minutes: int = Field(default=120, ge=1, le=480)
    reason: str = Field(
        default="Chế độ tạm nghỉ của phụ huynh", max_length=255
    )

    @field_validator("reason")
    @classmethod
    def strip_reason(cls, value: str) -> str:
        return value.strip() or "Chế độ tạm nghỉ của phụ huynh"


class ParentBreakResponse(BaseModel):
    """Trạng thái chế độ tạm nghỉ của phụ huynh."""

    child_id: int
    active: bool
    parent_break_until: datetime | None = None
    remaining_seconds: int = 0
    dispatch_results: list[dict[str, Any]] = Field(default_factory=list)


class AppRuleItem(BaseModel):
    """Luật kiểm soát ứng dụng kết hợp tên tệp thực thi & SHA-256 (F2)."""

    name: str = Field(default="", max_length=255)
    sha256: str | None = Field(default=None)
    mode: Literal["allow", "block"] = "block"
    notes: str = Field(default="", max_length=255)

    @field_validator("name")
    @classmethod
    def validate_app_name(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if any(ch in cleaned for ch in ("/", "\\", ":", "?", "*")):
            raise ValueError("Tên ứng dụng chỉ gồm tên tệp thực thi.")
        return cleaned

    @field_validator("sha256")
    @classmethod
    def validate_app_sha(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        return normalize_sha256_hex(value)

    @model_validator(mode="after")
    def require_name_or_sha(self) -> "AppRuleItem":
        if not self.name and not self.sha256:
            raise ValueError("AppRuleItem phải có tên tiến trình hoặc sha256.")
        return self


class ChildViewAccountRequest(BaseModel):
    """Tạo hoặc đặt lại tài khoản Góc của bé (child-view) theo NT5."""

    email: str = Field(..., min_length=5, max_length=255)
    password: str = Field(..., min_length=10, max_length=128)
    full_name: str = Field(default="", max_length=100)


class PolicyUpdateRequest(BaseModel):
    """Dữ liệu cập nhật chính sách quản lý thiết bị của trẻ (F1, F2, F5)."""

    daily_limit_minutes: int | None = Field(default=None, ge=0, le=1440)
    weekend_limit_minutes: int | None = Field(default=None, ge=0, le=1440)
    schedule_matrix: str | list[list[bool | int]] | None = None
    blocked_app_hashes: list[str] | None = None
    app_control_mode: Literal["blocklist", "allowlist"] | None = None
    app_rules: list[AppRuleItem] | None = None
    app_group_budgets: list[AppGroupBudgetItem] | None = None
    url_filter_rules: list[UrlFilterRuleItem] | None = None
    safesearch_enforced: bool | None = None

    @field_validator("schedule_matrix", mode="before")
    @classmethod
    def validate_schedule_matrix(cls, value: Any) -> str | None:
        if value is None:
            return None
        return normalize_schedule_bitstring(value)

    @field_validator("blocked_app_hashes")
    @classmethod
    def validate_blocked_app_hashes(
        cls, value: list[str] | None
    ) -> list[str] | None:
        if value is None:
            return None
        normalized: list[str] = []
        seen: set[str] = set()
        for item in value:
            digest = normalize_sha256_hex(item)
            if digest not in seen:
                seen.add(digest)
                normalized.append(digest)
        return normalized


class PolicyResponse(BaseModel):
    """Chính sách đã ký HMAC-SHA256 trả về cho Dashboard và Agent."""

    id: int
    child_id: int
    policy_version: int
    daily_limit_minutes: int
    weekend_limit_minutes: int
    schedule_matrix: str
    schedule_matrix_compressed: str
    blocked_app_hashes: list[str]
    app_control_mode: str = "blocklist"
    app_rules: list[dict[str, Any]] = Field(default_factory=list)
    app_group_budgets: list[dict[str, Any]] = Field(default_factory=list)
    url_filter_rules: list[dict[str, Any]] = Field(default_factory=list)
    safesearch_enforced: bool
    hmac_signature: str
    updated_at: datetime
    parent_break_until: datetime | None = None
    bonus_minutes_today: int = 0
    blocked_domains: list[str] = Field(default_factory=list)
    whitelist_domains: list[str] = Field(default_factory=list)
    quota_limited_domains: list[str] = Field(default_factory=list)
    schedule_limited_domains: list[str] = Field(default_factory=list)
    sync_dispatch: list[dict[str, Any]] = Field(default_factory=list)


class AuditLogResponse(BaseModel):
    """Bản ghi minh bạch kiểm toán NT5 trả về cho phụ huynh và trẻ."""

    id: int
    actor_id: int
    actor_email: str
    action: str
    target_child_id: int | None
    old_value: str
    new_value: str
    ip_address: str
    timestamp: datetime

    model_config = ConfigDict(from_attributes=True)
