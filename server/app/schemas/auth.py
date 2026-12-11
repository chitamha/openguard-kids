"""
Các schema Pydantic cho luồng Xác thực Phụ huynh (F5).
"""

from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator


class RegisterRequest(BaseModel):
    """Dữ liệu đầu vào khi đăng ký tài khoản phụ huynh."""

    email: EmailStr
    password: str = Field(..., min_length=10, max_length=128)
    full_name: str = Field(..., min_length=1, max_length=100)

    @field_validator("email", mode="before")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        """Chuẩn hóa email về chữ thường và bỏ khoảng trắng thừa."""
        if isinstance(value, str):
            return value.strip().lower()
        return value

    @field_validator("full_name")
    @classmethod
    def validate_full_name(cls, value: str) -> str:
        """Không cho phép họ tên chỉ chứa toàn khoảng trắng."""
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Họ và tên không được để trống.")
        return cleaned


class LoginRequest(BaseModel):
    """Dữ liệu đầu vào khi đăng nhập phụ huynh."""

    email: EmailStr
    password: str = Field(..., min_length=1, max_length=128)

    @field_validator("email", mode="before")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        """Chuẩn hóa email về chữ thường để đối chiếu thống nhất."""
        if isinstance(value, str):
            return value.strip().lower()
        return value


class UserResponse(BaseModel):
    """Thông tin phụ huynh trả về (tuyệt đối không lộ password_hash)."""

    id: int
    email: EmailStr
    full_name: str
    role: str
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class TokenResponse(BaseModel):
    """Phản hồi chứa JWT Access Token và thông tin phiên đăng nhập."""

    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserResponse
