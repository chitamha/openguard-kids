"""
Core configuration settings for OpenGuard Kids (OGK) Central Server.
"""

import os
from pathlib import Path
from typing import Literal

from pydantic import BaseModel

BASE_DIR = Path(__file__).resolve().parent.parent.parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)


class Settings(BaseModel):
    PROJECT_NAME: str = "OpenGuard Kids Central Server"
    VERSION: str = "1.0.0"
    API_V1_STR: str = "/api/v1"

    HOST: str = os.getenv("OGK_HOST", "127.0.0.1")
    PORT: int = int(os.getenv("OGK_PORT", "8000"))

    SQLITE_DB_PATH: str = os.getenv(
        "OGK_DB_PATH", str(DATA_DIR / "openguard.db")
    )

    @property
    def SQLALCHEMY_DATABASE_URL(self) -> str:
        return f"sqlite:///{self.SQLITE_DB_PATH}"

    SECRET_KEY: str = os.getenv(
        "OGK_SECRET_KEY",
        "OGK_DEV_SECRET_KEY_CHANGE_IN_PRODUCTION_2026_HMAC_SHA256",
    )
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    AUTH_MAX_FAILED_ATTEMPTS: int = 5
    AUTH_LOCKOUT_MINUTES: int = 15

    COOKIE_SECURE: bool = True
    COOKIE_SAMESITE: Literal["lax", "strict", "none"] = "lax"

    PIN_EXPIRE_SECONDS: int = 600

    HEARTBEAT_INTERVAL_SECONDS: int = 60

    MAX_COMMAND_LATENCY_SECONDS: float = 5.0


settings = Settings()
