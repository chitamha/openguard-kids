"""
Các schema Pydantic cho API quản lý danh mục 6 nhóm tên miền & NT6 (F2, NT2).
Phân hệ: server/app/schemas/domain.py (TV2 - Phú).
"""

from __future__ import annotations

import re
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

# 6 nhóm danh mục tên miền chuẩn khớp server/app/seeds/sample_domains.json
DOMAIN_CATEGORIES: tuple[str, ...] = (
    "education",
    "kids_entertainment",
    "social_media",
    "online_games",
    "doh_bypass",
    "harmful_content",
)
# Nhóm hệ thống dành riêng cho 7 tên miền Whitelist tối thượng NT6
EMERGENCY_CATEGORY: str = "emergency_nt6"
VALID_DOMAIN_CATEGORIES: frozenset[str] = frozenset(
    (*DOMAIN_CATEGORIES, EMERGENCY_CATEGORY)
)

# Đúng 7 tên miền cứu nạn khẩn cấp bất biến (Nguyên tắc NT6)
PERMANENT_NT6_WHITELIST: frozenset[str] = frozenset(
    {
        "111.vn",
        "tongdai111.vn",
        "hoctructuyen.tongdai111.vn",
        "bocongan.gov.vn",
        "moh.gov.vn",
        "khonggianmang.vn",
        "unicef.org",
    }
)

CATEGORY_LABELS: dict[str, str] = {
    "education": "Giáo dục & Học tập (ALLOW)",
    "kids_entertainment": "Giải trí thiếu nhi (ALLOW_WITH_SCHEDULE)",
    "social_media": "Mạng xã hội & Video ngắn (BLOCK_BY_DEFAULT)",
    "online_games": "Trò chơi trực tuyến (QUOTA_LIMITED)",
    "doh_bypass": "Máy chủ DNS-over-HTTPS (BLOCK_DOH)",
    "harmful_content": "Nội dung độc hại / cờ bạc / 18+ (BLOCK_BY_DEFAULT)",
    EMERGENCY_CATEGORY: "Whitelist cứu nạn khẩn cấp NT6 (Bất biến)",
}

_FQDN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)"
    r"(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$"
)
_FORBIDDEN_TOKENS = ("://", "/", "\\", "?", "#", "&", "=", "@", ":")


def normalize_domain_pattern(raw_domain: str) -> str:
    """Chuẩn hóa FQDN hoặc wildcard '*.domain.com' tuân thủ NT2."""
    cleaned = raw_domain.strip().lower().removesuffix(".")
    if not cleaned:
        raise ValueError("INVALID_DOMAIN: Tên miền không được để trống.")
    if any(tok in cleaned for tok in _FORBIDDEN_TOKENS) or any(
        ch.isspace() for ch in cleaned
    ):
        raise ValueError(
            "INVALID_DOMAIN: NT2 chỉ cho phép FQDN thuần, không URL/path."
        )
    if cleaned.startswith("*."):
        base = cleaned[2:]
        if not _FQDN_RE.match(base):
            raise ValueError(f"INVALID_DOMAIN: Wildcard không hợp lệ: {base}")
        return f"*.{base}"
    if not _FQDN_RE.match(cleaned):
        raise ValueError(f"INVALID_DOMAIN: Không đúng chuẩn FQDN: {cleaned}")
    return cleaned


def is_protected_nt6_domain(domain_pattern: str) -> bool:
    """Kiểm tra tên miền/wildcard có đụng 7 miền Whitelist tối thượng NT6."""
    cleaned = domain_pattern.strip().lower().removesuffix(".")
    base = cleaned[2:] if cleaned.startswith("*.") else cleaned
    for protected in PERMANENT_NT6_WHITELIST:
        if base == protected or base.endswith(f".{protected}"):
            return True
        if cleaned.startswith("*.") and protected.endswith(f".{base}"):
            return True
    return False


class DomainRuleCreateRequest(BaseModel):
    """Dữ liệu tạo mới một luật tên miền (F2)."""

    model_config = ConfigDict(extra="forbid")

    domain: str = Field(..., min_length=3, max_length=255)
    category: str = Field(..., min_length=1, max_length=50)
    is_blocked: bool = True
    is_whitelist: bool = False
    notes: str = Field(default="", max_length=255)

    @field_validator("domain")
    @classmethod
    def validate_domain(cls, value: str) -> str:
        return normalize_domain_pattern(value)

    @field_validator("category")
    @classmethod
    def validate_category(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if cleaned not in VALID_DOMAIN_CATEGORIES:
            raise ValueError(
                "INVALID_CATEGORY: category phải thuộc 6 nhóm chuẩn: "
                f"{', '.join(DOMAIN_CATEGORIES)}."
            )
        return cleaned

    @field_validator("notes")
    @classmethod
    def strip_notes(cls, value: str) -> str:
        return value.strip()


class DomainRuleUpdateRequest(BaseModel):
    """Dữ liệu cập nhật một luật tên miền (F2)."""

    model_config = ConfigDict(extra="forbid")

    domain: str | None = Field(default=None, min_length=3, max_length=255)
    category: str | None = Field(default=None, min_length=1, max_length=50)
    is_blocked: bool | None = None
    is_whitelist: bool | None = None
    notes: str | None = Field(default=None, max_length=255)

    @field_validator("domain")
    @classmethod
    def validate_domain(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return normalize_domain_pattern(value)

    @field_validator("category")
    @classmethod
    def validate_category(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip().lower()
        if cleaned not in VALID_DOMAIN_CATEGORIES:
            raise ValueError(
                "INVALID_CATEGORY: category phải thuộc 6 nhóm chuẩn."
            )
        return cleaned

    @field_validator("notes")
    @classmethod
    def strip_notes(cls, value: str | None) -> str | None:
        return None if value is None else value.strip()


class DomainRuleResponse(BaseModel):
    """Phản hồi chi tiết một luật tên miền."""

    id: int
    domain: str
    category: str
    is_blocked: bool
    is_whitelist: bool
    is_nt6_protected: bool = False
    notes: str
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class DomainCategoryInfo(BaseModel):
    """Thông tin thống kê từng nhóm danh mục tên miền."""

    category: str
    label: str
    count: int


class DomainCategoriesResponse(BaseModel):
    """Danh sách 6 nhóm danh mục chuẩn & 7 miền Whitelist tối thượng NT6."""

    categories: list[DomainCategoryInfo]
    permanent_nt6_whitelist: list[str]
    total_rules: int


class DomainSeedResponse(BaseModel):
    """Kết quả nạp dữ liệu mẫu từ server/app/seeds/sample_domains.json."""

    inserted: int
    skipped: int
    nt6_protected_count: int
    total_rules: int
