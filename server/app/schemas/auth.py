"""
Các schema Pydantic cho luồng Xác thực Phụ huynh (F5).
"""

from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

USER_ROLE_PARENT = "parent"
USER_ROLE_CHILD_VIEW = "child-view"
USER_ROLE_ADMIN = "admin"
VALID_USER_ROLES = frozenset(
    {USER_ROLE_PARENT, USER_ROLE_CHILD_VIEW, USER_ROLE_ADMIN}
)


def _normalize_email_value(value: str) -> str:
    """Chuẩn hóa email về chữ thường và bỏ khoảng trắng thừa."""
    if isinstance(value, str):
        return value.strip().lower()
    return value


def _validate_non_empty_name(value: str) -> str:
    """Không cho phép họ tên chỉ chứa toàn khoảng trắng."""
    cleaned = value.strip()
    if not cleaned:
        raise ValueError("Họ và tên không được để trống.")
    return cleaned


class RegisterRequest(BaseModel):
    """Dữ liệu đầu vào khi đăng ký tài khoản phụ huynh."""

    email: EmailStr
    password: str = Field(..., min_length=10, max_length=128)
    full_name: str = Field(..., min_length=1, max_length=100)

    @field_validator("email", mode="before")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        """Chuẩn hóa email về chữ thường và bỏ khoảng trắng thừa."""
        return _normalize_email_value(value)

    @field_validator("full_name")
    @classmethod
    def validate_full_name(cls, value: str) -> str:
        """Không cho phép họ tên chỉ chứa toàn khoảng trắng."""
        return _validate_non_empty_name(value)


class LoginRequest(BaseModel):
    """Dữ liệu đầu vào khi đăng nhập phụ huynh (hỗ trợ TOTP tùy chọn)."""

    email: EmailStr
    password: str = Field(..., min_length=1, max_length=128)
    totp_code: str | None = Field(default=None, max_length=16)

    @field_validator("email", mode="before")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        """Chuẩn hóa email về chữ thường để đối chiếu thống nhất."""
        return _normalize_email_value(value)


class TotpSetupResponse(BaseModel):
    """Thông tin khởi tạo xác thực 2 bước TOTP (RFC 6238)."""

    secret: str
    otpauth_uri: str
    issuer: str
    account_email: str
    totp_enabled: bool = False


class TotpCodeRequest(BaseModel):
    """Payload xác thực mã TOTP 6 chữ số."""

    totp_code: str = Field(..., min_length=6, max_length=16)


class TotpDisableRequest(BaseModel):
    """Payload tắt TOTP (yêu cầu mật khẩu hiện tại và mã TOTP)."""

    password: str = Field(..., min_length=1, max_length=128)
    totp_code: str = Field(..., min_length=6, max_length=16)


class TotpStatusResponse(BaseModel):
    """Trạng thái bật/tắt xác thực 2 bước TOTP."""

    totp_enabled: bool
    message: str = ""


class TotpVerifyResponse(BaseModel):
    """Kết quả xác minh mã TOTP bước 2 cho phụ huynh."""

    valid: bool
    message: str = ""


class UserResponse(BaseModel):
    """Thông tin tài khoản trả về (tuyệt đối không lộ password_hash/TOTP)."""

    id: int
    email: EmailStr
    full_name: str
    role: str
    linked_child_id: int | None = None
    totp_enabled: bool = False
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class TokenResponse(BaseModel):
    """Phản hồi chứa JWT Access Token và thông tin phiên đăng nhập."""

    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserResponse
