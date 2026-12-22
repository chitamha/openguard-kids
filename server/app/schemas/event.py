"""
Các schema Pydantic cho thu thập sự kiện theo lô (Idempotent) & tuân thủ NT2:
- Từ chối nghiêm ngặt payload vi phạm NT2 (URL path, query string,
  tiêu đề cửa sổ, ảnh chụp màn hình, keylogger) với mã lỗi 422.
- Hỗ trợ phản hồi khử trùng qua idempotency_key và xóa dữ liệu trẻ em (F3).
"""

import re
from datetime import UTC, datetime
from typing import Any

from pydantic import (
    AliasChoices,
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

from server.app.core.security import normalize_sha256_hex

F3_CANONICAL_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "app_start",
        "app_stop",
        "domain_query",
        "blocked_app",
        "blocked_domain",
        "quota_warning",
        "locked",
        "unlock_request",
        "override_granted",
    }
)
LEGACY_EVENT_TYPES = {
    "app_usage": "app_stop",
    "app_active": "app_stop",
    "device_usage": "app_stop",
    "app_blocked": "blocked_app",
    "web_blocked": "blocked_domain",
    "web_usage": "domain_query",
    "screen_locked": "locked",
}
ALLOWED_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "app_usage",
        "device_usage",
        "app_active",
        "app_start",
        "app_stop",
        "app_blocked",
        "blocked_app",
        "web_blocked",
        "blocked_domain",
        "web_usage",
        "domain_query",
        "quota_warning",
        "screen_locked",
        "locked",
        "unlock_request",
        "override_granted",
        "clock_tampered",
        "dns_tampered",
    }
)
ACTIVE_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "app_usage",
        "app_active",
        "app_stop",
        "web_usage",
        "domain_query",
        "device_usage",
    }
)
APP_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "app_usage",
        "app_active",
        "app_start",
        "app_stop",
        "app_blocked",
        "blocked_app",
    }
)
APP_BLOCKED_EVENT_TYPES: frozenset[str] = frozenset(
    {"app_blocked", "blocked_app"}
)
WEB_EVENT_TYPES: frozenset[str] = frozenset(
    {"web_blocked", "blocked_domain", "web_usage", "domain_query"}
)
WEB_BLOCKED_EVENT_TYPES: frozenset[str] = frozenset(
    {"web_blocked", "blocked_domain"}
)
SECURITY_ALERT_EVENT_TYPES: frozenset[str] = frozenset(
    {"clock_tampered", "dns_tampered"}
)
TECHNICAL_AUDIT_ACTIONS = frozenset(
    f"TECHNICAL_ALERT_{kind.upper()}" for kind in SECURITY_ALERT_EVENT_TYPES
)
ACTIVITY_EVENT_TYPES: frozenset[str] = (
    ALLOWED_EVENT_TYPES - SECURITY_ALERT_EVENT_TYPES
)
_MULTIPART_PUBLIC_SUFFIXES: frozenset[str] = frozenset(
    {
        "edu.vn",
        "gov.vn",
        "com.vn",
        "net.vn",
        "org.vn",
        "info.vn",
        "ac.vn",
        "co.uk",
        "org.uk",
        "ac.uk",
        "com.au",
        "edu.au",
        "co.jp",
        "ne.jp",
    }
)


def normalize_second_level_domain(raw_domain: str) -> str:
    """Rút gọn FQDN về tên miền cấp hai trước khi lưu (F3, NT2)."""
    host = raw_domain.strip().lower()
    host = host.removeprefix("*.")
    host = host.rstrip(".")
    parts = [part for part in host.split(".") if part]
    if len(parts) <= 2:
        return host
    tail2 = ".".join(parts[-2:])
    if tail2 in _MULTIPART_PUBLIC_SUFFIXES:
        return ".".join(parts[-3:])
    return tail2


FORBIDDEN_NT2_KEYS: frozenset[str] = frozenset(
    {
        "url",
        "full_url",
        "url_path",
        "path",
        "query",
        "query_string",
        "params",
        "window_title",
        "title",
        "page_title",
        "tab_title",
        "keystrokes",
        "keylog",
        "screenshot",
        "screenshots",
        "screen_capture",
        "clipboard",
    }
)

_FORBIDDEN_SUBJECT_CHARS = frozenset(("/", "\\", "?", "&", "=", "#", "@", ":"))
_FQDN_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(\.[A-Za-z0-9-]{1,63})+$"
)
_BINARY_NAME_PATTERN = re.compile(
    r"^[\w(\[][\w.+()\[\]~!$',%-]{0,254}$",
    re.UNICODE,
)


def _scan_forbidden_nt2_keys(value: Any) -> None:
    """Từ chối mọi trường vi phạm NT2 (URL, title, keylog...) lồng nhau."""
    if isinstance(value, dict):
        for raw_key, nested in value.items():
            key_lower = str(raw_key).strip().lower()
            if key_lower in FORBIDDEN_NT2_KEYS:
                raise ValueError(
                    "INVALID_PAYLOAD_STRUCTURE: Payload violates NT2 "
                    f"(forbidden field '{raw_key}')."
                )
            _scan_forbidden_nt2_keys(nested)
    elif isinstance(value, list):
        for item in value:
            _scan_forbidden_nt2_keys(item)


class EventItemRequest(BaseModel):
    """Một bản ghi sự kiện hoạt động chuẩn NT2 trong lô gửi từ Agent."""

    model_config = ConfigDict(extra="forbid")

    event_type: str = Field(
        min_length=1, max_length=50,
        validation_alias=AliasChoices("type", "event_type"),
    )
    subject: str = Field(..., min_length=1, max_length=255)
    duration_sec: int = Field(default=0, ge=0, le=86400)
    timestamp: datetime | None = Field(
        default=None, validation_alias=AliasChoices("ts", "timestamp"),
    )
    sha256: str | None = Field(default=None)
    policy_id: int | None = Field(default=None, ge=0)

    @model_validator(mode="before")
    @classmethod
    def reject_nt2_forbidden_fields(cls, data: Any) -> Any:
        _scan_forbidden_nt2_keys(data)
        return data

    @field_validator("event_type")
    @classmethod
    def validate_event_type(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if cleaned not in ALLOWED_EVENT_TYPES:
            raise ValueError(
                "INVALID_PAYLOAD_STRUCTURE: Unsupported event_type "
                f"'{value}'."
            )
        return cleaned

    @field_validator("sha256")
    @classmethod
    def validate_sha256(cls, value: str | None) -> str | None:
        if value is None:
            return None
        try:
            return normalize_sha256_hex(value)
        except ValueError as exc:
            raise ValueError(
                "INVALID_PAYLOAD_STRUCTURE: Invalid SHA-256 digest."
            ) from exc

    @field_validator("timestamp")
    @classmethod
    def normalize_timestamp(cls, value: datetime | None) -> datetime | None:
        if value is not None and value.tzinfo is not None:
            return value.astimezone(UTC)
        return value

    @model_validator(mode="after")
    def validate_subject_nt2(self) -> "EventItemRequest":
        cleaned = self.subject.strip()
        if not cleaned:
            raise ValueError(
                "INVALID_PAYLOAD_STRUCTURE: Event subject must not be blank."
            )
        if "://" in cleaned:
            raise ValueError(
                "INVALID_PAYLOAD_STRUCTURE: NT2 prohibits full URLs "
                "with scheme."
            )
        if any(ch in _FORBIDDEN_SUBJECT_CHARS for ch in cleaned):
            raise ValueError(
                "INVALID_PAYLOAD_STRUCTURE: NT2 prohibits URL paths, "
                "query parameters, or filesystem paths."
            )
        if any(ch.isspace() for ch in cleaned):
            raise ValueError(
                "INVALID_PAYLOAD_STRUCTURE: NT2 prohibits window titles "
                "or whitespace in subject."
            )

        if self.event_type in WEB_EVENT_TYPES:
            lowered = cleaned.lower()
            if not _FQDN_PATTERN.match(lowered):
                raise ValueError(
                    "INVALID_PAYLOAD_STRUCTURE: Web event subject must be "
                    "a pure FQDN without URL path or query."
                )
            self.subject = normalize_second_level_domain(lowered)
        else:
            if not _BINARY_NAME_PATTERN.match(cleaned):
                raise ValueError(
                    "INVALID_PAYLOAD_STRUCTURE: App event subject must be "
                    "an executable name without path or window title."
                )
            self.subject = cleaned
        return self


class EventBatchRequest(BaseModel):
    """Lô sự kiện kèm idempotency_key (UUID v4) để chống ghi trùng."""

    model_config = ConfigDict(extra="forbid")

    idempotency_key: str = Field(..., min_length=1, max_length=128)
    device_id: str | None = Field(default=None, min_length=1, max_length=64)
    events: list[EventItemRequest] = Field(..., min_length=1, max_length=1000)

    @model_validator(mode="before")
    @classmethod
    def reject_nt2_forbidden_fields(cls, data: Any) -> Any:
        _scan_forbidden_nt2_keys(data)
        return data

    @field_validator("idempotency_key")
    @classmethod
    def validate_idempotency_key(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or any(ch.isspace() for ch in cleaned):
            raise ValueError(
                "INVALID_PAYLOAD_STRUCTURE: idempotency_key must be a "
                "non-empty identifier without whitespace."
            )
        return cleaned

    @field_validator("device_id")
    @classmethod
    def validate_device_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError(
                "INVALID_PAYLOAD_STRUCTURE: device_id must not be blank."
            )
        return cleaned


class EventBatchResponse(BaseModel):
    """Phản hồi tiếp nhận hoặc khử trùng lô sự kiện."""

    status: str
    code: str
    idempotency_key: str
    device_id: str
    child_id: int
    accepted_count: int
    deduplicated: bool


class EventResponse(BaseModel):
    """Thông tin sự kiện đã lưu trả về cho Dashboard và Child View (NT5)."""

    id: int
    device_id: str
    child_id: int
    event_type: str
    subject: str
    duration_sec: int
    policy_id: int | None = None
    timestamp: datetime

    model_config = ConfigDict(from_attributes=True)


class ChildEventsSummaryResponse(BaseModel):
    """Tổng hợp thống kê và danh sách sự kiện gần đây của một trẻ."""

    child_id: int
    total_events: int
    total_active_seconds: int
    blocked_attempts: int
    technical_alerts: int = 0
    limit: int = 50
    offset: int = 0
    events: list[EventResponse]


class EraseChildDataResponse(BaseModel):
    """Kết quả API 'Xóa toàn bộ dữ liệu của con tôi' (F3 - NĐ 13/2023)."""

    message: str
    child_id: int | None = None
    deleted_events: int
    deleted_batches: int
    deleted_requests: int
    deleted_profile: bool = False
