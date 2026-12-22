"""
Core configuration settings for OpenGuard Kids (OGK) Central Server.
Supports local development and Cloud VPS deployments via `.env` and `OGK_*`
environment variables.
"""

import json
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import AliasChoices, Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent.parent
ROOT_DIR = BASE_DIR.parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)

DEFAULT_CORS_ORIGINS: list[str] = [
    "http://127.0.0.1:8000",
    "http://localhost:8000",
    "http://127.0.0.1:3000",
    "http://localhost:3000",
]


def _normalize_origin(origin: str) -> str:
    cleaned = origin.strip().rstrip("/")
    if cleaned == "*":
        raise ValueError(
            "Wildcard '*' is not allowed in CORS_ORIGINS; "
            "specify explicit domain origins."
        )
    return cleaned


def _extract_raw_origins(value: Any) -> list[str]:
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return []
        if stripped.startswith(("[", "{")):
            try:
                loaded = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ValueError("Invalid JSON in CORS_ORIGINS.") from exc
            if not isinstance(loaded, list):
                raise ValueError("CORS_ORIGINS JSON value must be a list.")
            return [str(item) for item in loaded]
        return stripped.split(",")
    if isinstance(value, (list, tuple, set)):
        return [str(item) for item in value]
    raise ValueError("CORS_ORIGINS must be a list or string.")


class Settings(BaseSettings):
    """Central Server settings loaded from environment and `.env` files."""

    model_config = SettingsConfigDict(
        env_prefix="OGK_",
        env_file=(
            str(ROOT_DIR / ".env"),
            str(BASE_DIR / ".env"),
            ".env",
        ),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
        populate_by_name=True,
    )

    PROJECT_NAME: str = "OpenGuard Kids Central Server"
    VERSION: str = "1.0.0"
    API_V1_STR: str = "/api/v1"

    HOST: str = "0.0.0.0"
    PORT: int = Field(default=8000, ge=1, le=65535)

    SQLITE_DB_PATH: str = Field(
        default=str(DATA_DIR / "openguard.db"),
        validation_alias=AliasChoices(
            "OGK_DB_PATH", "OGK_SQLITE_DB_PATH", "SQLITE_DB_PATH"
        ),
    )

    @property
    def SQLALCHEMY_DATABASE_URL(self) -> str:
        return f"sqlite:///{self.SQLITE_DB_PATH}"

    SECRET_KEY: str = Field(
        default="OGK_DEV_SECRET_KEY_CHANGE_IN_PRODUCTION_2026_HMAC_SHA256",
        min_length=16,
    )

    @field_validator("SECRET_KEY")
    @classmethod
    def reject_placeholder_secret_key(cls, value: str) -> str:
        """Từ chối chuỗi giữ chỗ CHANGE_ME_* từ .env.example."""
        cleaned = value.strip()
        if cleaned.upper().startswith("CHANGE_ME_"):
            raise ValueError(
                "OGK_SECRET_KEY must be replaced with a strong random secret."
            )
        return cleaned

    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    PARENT_SESSION_EXPIRE_HOURS: int = Field(default=12, ge=1, le=168)

    AUTH_MAX_FAILED_ATTEMPTS: int = 5
    AUTH_LOCKOUT_MINUTES: int = 15
    AUTH_IP_MAX_FAILED_ATTEMPTS: int = Field(default=5, ge=1, le=100)
    AUTH_IP_RATE_LIMIT: str = "20/minute"
    AUTH_REGISTER_RATE_LIMIT: str = "15/minute"
    AUTH_REFRESH_RATE_LIMIT: str = "60/minute"
    AUTH_TOTP_RATE_LIMIT: str = "10/minute"
    ENROLL_PAIR_RATE_LIMIT: str = "15/minute"
    ENROLL_PIN_RATE_LIMIT: str = "20/minute"
    ENROLL_REFRESH_RATE_LIMIT: str = "30/minute"
    REQUESTS_WRITE_RATE_LIMIT: str = "30/minute"
    TASKS_WRITE_RATE_LIMIT: str = "30/minute"
    POLICY_WRITE_RATE_LIMIT: str = "60/minute"
    PARENT_BREAK_RATE_LIMIT: str = "15/minute"
    EVENTS_ERASE_RATE_LIMIT: str = "10/minute"
    EXPORT_RATE_LIMIT: str = "20/minute"

    CORS_ORIGINS: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: list(DEFAULT_CORS_ORIGINS)
    )
    TRUST_PROXY_HEADERS: bool = True
    FORWARDED_ALLOW_IPS: str = (
        "127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
    )

    # --- Local Lab Direct HTTPS/WSS (TLS 1.2+ Self-Signed CA) ---
    SSL_CERTFILE: str | None = None
    SSL_KEYFILE: str | None = None
    SSL_CA_CERTS: str | None = None
    TLS_MIN_VERSION: Literal["TLSv1.2", "TLSv1.3"] = "TLSv1.2"

    COOKIE_SECURE: bool | Literal["auto"] = "auto"
    COOKIE_SAMESITE: Literal["lax", "strict", "none"] = "lax"

    @field_validator(
        "SSL_CERTFILE", "SSL_KEYFILE", "SSL_CA_CERTS", mode="before"
    )
    @classmethod
    def parse_optional_tls_path(cls, value: Any) -> str | None:
        """Normalize blank TLS file path env vars to None."""
        if value is None:
            return None
        cleaned = str(value).strip()
        return cleaned if cleaned else None

    @field_validator("TLS_MIN_VERSION", mode="before")
    @classmethod
    def parse_tls_min_version(cls, value: Any) -> str:
        """Normalize TLS minimum version string to TLSv1.2 or TLSv1.3."""
        cleaned = str(value).strip().lower()
        if cleaned in {"tlsv1.3", "tls1.3", "1.3"}:
            return "TLSv1.3"
        if cleaned in {"tlsv1.2", "tls1.2", "1.2", ""}:
            return "TLSv1.2"
        raise ValueError("TLS_MIN_VERSION must be 'TLSv1.2' or 'TLSv1.3'.")

    @field_validator("COOKIE_SECURE", mode="before")
    @classmethod
    def parse_cookie_secure(cls, value: Any) -> Any:
        """Allow explicit bool or 'auto' (HTTPS-aware) for Cookie Secure."""
        if isinstance(value, str) and value.strip().lower() == "auto":
            return "auto"
        return value

    PIN_EXPIRE_SECONDS: int = 600

    HEARTBEAT_INTERVAL_SECONDS: int = 60

    MAX_COMMAND_LATENCY_SECONDS: float = 5.0

    # Decree 13/2023/ND-CP data retention policy (90 days)
    POLICY_TIMEZONE_OFFSET_HOURS: int = Field(default=7, ge=-12, le=14)

    @property
    def policy_offset_minutes(self) -> int:
        return self.POLICY_TIMEZONE_OFFSET_HOURS * 60

    EVENT_RETENTION_DAYS: int = Field(default=90, ge=1, le=3650)
    CLEANUP_INTERVAL_SECONDS: int = Field(default=3600, ge=1)

    @field_validator("CORS_ORIGINS", mode="before")
    @classmethod
    def parse_cors_origins(cls, value: Any) -> list[str]:
        """Parse comma-separated or JSON array CORS origins from env."""
        raw_items = _extract_raw_origins(value)
        origins: list[str] = []
        for item in raw_items:
            normalized = _normalize_origin(item)
            if normalized:
                origins.append(normalized)
        return origins


settings = Settings()
