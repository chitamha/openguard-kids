"""
API Ghép đôi Thiết bị an toàn bằng mã PIN 8 số (F4, Điều 19 NĐ 13/2023):
- Sinh mã PIN 8 số (hạn 10 phút = 600 giây) gắn với child_id thuộc phụ huynh
- Kiểm định dấu vân tay phần cứng device_fingerprint (SHA-256)
- Cấp phát JWT Access Token & Refresh Token riêng cho thiết bị
- Kiểm tra quyền sở hữu hồ sơ trẻ & thiết bị ở tầng DB để chống IDOR
"""

import hmac
import json
import secrets
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import (
    AliasChoices,
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
)
from sqlalchemy.orm import Session

from server.app.api.v1.auth import (
    _revoke_jti,
    get_current_parent,
    get_owned_child_or_403,
    record_audit_log,
    resolve_device_from_payload,
)
from server.app.api.v1.policy import ensure_latest_policy
from server.app.core.config import settings
from server.app.core.rate_limit import limiter
from server.app.core.security import (
    TokenError,
    TokenExpiredError,
    create_access_token,
    create_refresh_token,
    decode_token,
    derive_child_hmac_secret,
    extract_client_ip,
    normalize_sha256_hex,
)
from server.app.db.session import get_db
from server.app.models.child import Child
from server.app.models.device import Device
from server.app.models.pending_command import ProfileRemoval
from server.app.models.user import User
from server.app.schemas.auth import USER_ROLE_ADMIN

router = APIRouter(prefix="/enroll", tags=["Device Enrollment"])


def _strip_non_empty(value: str, label: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{label} must not be blank.")
    return cleaned


class EnrollPinRequest(BaseModel):
    """Yêu cầu sinh mã PIN ghép đôi 8 số từ phụ huynh."""

    child_id: int = Field(..., gt=0)
    device_name: str = Field(
        default="Windows PC", min_length=1, max_length=100
    )

    @field_validator("device_name")
    @classmethod
    def validate_device_name(cls, value: str) -> str:
        return _strip_non_empty(value, "Device name")


class EnrollPinResponse(BaseModel):
    """Phản hồi chứa mã PIN 8 số (hạn 10 phút) và dữ liệu QR."""

    pin_code: str
    child_id: int
    device_name: str
    expires_in_seconds: int
    expires_at: datetime
    qr_payload: str


class EnrollPairRequest(BaseModel):
    """Yêu cầu kích hoạt ghép đôi từ Windows Agent bằng mã PIN & phần cứng."""

    model_config = ConfigDict(populate_by_name=True)

    pin_code: str = Field(
        ...,
        min_length=1,
        max_length=16,
        validation_alias=AliasChoices("pin_code", "pin"),
    )
    device_fingerprint: str = Field(
        ...,
        min_length=1,
        max_length=128,
        validation_alias=AliasChoices("device_fingerprint", "fingerprint"),
    )
    hostname: str = Field(..., min_length=1, max_length=100)
    os_version: str = Field(
        default="Windows 11 x64", min_length=1, max_length=100
    )

    @field_validator("pin_code")
    @classmethod
    def strip_pin(cls, value: str) -> str:
        return value.strip()

    @field_validator("hostname")
    @classmethod
    def validate_hostname(cls, value: str) -> str:
        return _strip_non_empty(value, "Hostname")

    @field_validator("os_version")
    @classmethod
    def validate_os_version(cls, value: str) -> str:
        return _strip_non_empty(value, "OS version")


class EnrollPairResponse(BaseModel):
    """Thông tin thiết bị đã ghép đôi, cặp JWT và khóa HMAC riêng cho Agent."""

    device_id: str
    child_id: int
    hostname: str
    os_version: str
    access_token: str
    refresh_token: str
    hmac_secret: str
    token_type: str = "bearer"
    expires_in: int
    policy_version: int


class DeviceRefreshRequest(BaseModel):
    """Yêu cầu làm mới JWT Access Token của thiết bị đã ghép đôi."""

    refresh_token: str = Field(..., min_length=1)
    device_fingerprint: str | None = Field(default=None, max_length=128)


class DeviceRefreshResponse(BaseModel):
    """Phản hồi cấp lại cặp JWT token và khóa HMAC cho thiết bị."""

    device_id: str
    child_id: int
    access_token: str
    refresh_token: str
    hmac_secret: str
    token_type: str = "bearer"
    expires_in: int


class DeviceResponse(BaseModel):
    """Thông tin thiết bị đã ghép đôi trả về cho Dashboard phụ huynh."""

    id: int
    device_id: str
    child_id: int
    hostname: str
    os_version: str
    is_active: bool
    last_heartbeat: datetime
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


@dataclass
class _PinRecord:
    pin_code: str
    child_id: int
    parent_id: int
    device_name: str
    expires_monotonic: float
    expires_at: datetime


class EnrollmentPinStore:
    """Kho lưu trữ mã PIN 8 số trong bộ nhớ có khóa luồng và TTL 10 phút."""

    def __init__(
        self,
        ttl_seconds: int = settings.PIN_EXPIRE_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.ttl_seconds = ttl_seconds
        self._clock = clock
        self._pins: dict[str, _PinRecord] = {}
        self._lock = threading.Lock()

    def _purge_expired_locked(self, now: float) -> None:
        expired = [
            key
            for key, record in self._pins.items()
            if now > record.expires_monotonic
        ]
        for key in expired:
            del self._pins[key]

    def create_pin(
        self, child_id: int, parent_id: int, device_name: str
    ) -> _PinRecord:
        """Sinh mã PIN 8 số ngẫu nhiên an toàn hiệu lực 10 phút."""
        now_mono = self._clock()
        expires_at = datetime.now(UTC) + timedelta(seconds=self.ttl_seconds)
        with self._lock:
            self._purge_expired_locked(now_mono)
            pin_code = f"{secrets.randbelow(100_000_000):08d}"
            while pin_code in self._pins:  # pragma: no cover
                pin_code = f"{secrets.randbelow(100_000_000):08d}"
            record = _PinRecord(
                pin_code=pin_code,
                child_id=child_id,
                parent_id=parent_id,
                device_name=device_name,
                expires_monotonic=now_mono + self.ttl_seconds,
                expires_at=expires_at,
            )
            self._pins[pin_code] = record
            return record

    def _find_key_locked(self, pin_code: str) -> str | None:
        if len(pin_code) != 8 or not pin_code.isdigit():
            return None
        matched_key: str | None = None
        for stored_pin in self._pins:
            if hmac.compare_digest(stored_pin, pin_code):
                matched_key = stored_pin
        return matched_key

    def peek_valid(self, pin_code: str) -> _PinRecord | None:
        """Kiểm tra mã PIN còn hiệu lực mà chưa tiêu thụ."""
        now_mono = self._clock()
        with self._lock:
            self._purge_expired_locked(now_mono)
            matched_key = self._find_key_locked(pin_code)
            if matched_key is None:
                return None
            return self._pins[matched_key]

    def consume_pin(self, pin_code: str) -> _PinRecord | None:
        """Xác thực và tiêu thụ mã PIN một lần duy nhất."""
        now_mono = self._clock()
        with self._lock:
            self._purge_expired_locked(now_mono)
            matched_key = self._find_key_locked(pin_code)
            if matched_key is None:
                return None
            return self._pins.pop(matched_key)

    def clear(self) -> None:
        """Xóa toàn bộ PIN đang lưu (dùng để dọn dẹp giữa các unit test)."""
        with self._lock:
            self._pins.clear()


enrollment_pin_store = EnrollmentPinStore()


def _issue_device_tokens(device: Device) -> tuple[str, str]:
    claims: dict[str, Any] = {
        "role": "device",
        "device_id": device.device_id,
        "child_id": device.child_id,
        "fingerprint_hash": device.fingerprint_hash,
    }
    access_token = create_access_token(device.device_id, extra_claims=claims)
    refresh_token = create_refresh_token(device.device_id, extra_claims=claims)
    return access_token, refresh_token


@router.post("/pin", response_model=EnrollPinResponse)
@limiter.limit(settings.ENROLL_PIN_RATE_LIMIT)
def generate_enroll_pin(
    payload: EnrollPinRequest,
    request: Request,
    current_user: Annotated[User, Depends(get_current_parent)],
    db: Annotated[Session, Depends(get_db)],
) -> EnrollPinResponse:
    """Phụ huynh sinh mã PIN 8 số (10 phút) cho hồ sơ trẻ thuộc sở hữu."""
    child = get_owned_child_or_403(db, payload.child_id, current_user.id)
    record = enrollment_pin_store.create_pin(
        child_id=child.id,
        parent_id=current_user.id,
        device_name=payload.device_name,
    )
    record_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action="GENERATE_ENROLL_PIN",
        target_child_id=child.id,
        new_value=json.dumps(
            {"device_name": record.device_name}, ensure_ascii=False
        ),
        ip_address=extract_client_ip(request),
    )
    db.commit()

    qr_payload = json.dumps(
        {
            "pin_code": record.pin_code,
            "child_id": record.child_id,
            "device_name": record.device_name,
            "expires_at": record.expires_at.isoformat(),
        },
        ensure_ascii=False,
    )
    return EnrollPinResponse(
        pin_code=record.pin_code,
        child_id=record.child_id,
        device_name=record.device_name,
        expires_in_seconds=enrollment_pin_store.ttl_seconds,
        expires_at=record.expires_at,
        qr_payload=qr_payload,
    )


@router.post("/pair", response_model=EnrollPairResponse)
@limiter.limit(settings.ENROLL_PAIR_RATE_LIMIT)
def pair_device(
    payload: EnrollPairRequest,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> EnrollPairResponse:
    """Agent gửi mã PIN 8 số và device_fingerprint để ghép đôi thiết bị."""
    try:
        normalized_fp = normalize_sha256_hex(
            payload.device_fingerprint, reject_all_zero=True
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "error_code": "INVALID_DEVICE_FINGERPRINT",
                "message": (
                    "device_fingerprint phải là chuỗi SHA-256 64 ký tự hex."
                ),
            },
        ) from exc

    pin_record = enrollment_pin_store.peek_valid(payload.pin_code)
    if pin_record is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "error_code": "PIN_EXPIRED_OR_INVALID",
                "message": "Mã PIN đã hết hạn hoặc không hợp lệ.",
            },
        )

    child = get_owned_child_or_403(
        db, pin_record.child_id, pin_record.parent_id
    )
    parent = db.query(User).filter(User.id == pin_record.parent_id).first()
    actor_email = parent.email if parent is not None else "parent@ogk.local"

    existing_device = (
        db.query(Device)
        .filter(Device.fingerprint_hash == normalized_fp)
        .first()
    )
    if existing_device is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error_code": "DEVICE_ALREADY_PAIRED",
                "message": (
                    "Phần cứng này đã ghép đôi trước đó. "
                    "Vui lòng xóa thiết bị cũ trước khi kích hoạt lại."
                ),
            },
        )

    consumed = enrollment_pin_store.consume_pin(payload.pin_code)
    if consumed is None:  # pragma: no cover
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "error_code": "PIN_EXPIRED_OR_INVALID",
                "message": "Mã PIN đã hết hạn hoặc đã được sử dụng.",
            },
        )

    device = Device(
        device_id=f"dev_{uuid.uuid4().hex[:16]}",
        child_id=child.id,
        hostname=payload.hostname,
        fingerprint_hash=normalized_fp,
        os_version=payload.os_version,
        is_active=True,
    )
    db.add(device)
    db.flush()

    policy = ensure_latest_policy(db, child.id)
    record_audit_log(
        db,
        actor_id=consumed.parent_id,
        actor_email=actor_email,
        action="PAIR_DEVICE",
        target_child_id=child.id,
        new_value=json.dumps(
            {
                "device_id": device.device_id,
                "hostname": device.hostname,
            },
            ensure_ascii=False,
        ),
        ip_address=extract_client_ip(request),
    )
    db.commit()
    db.refresh(device)

    access_token, refresh_token = _issue_device_tokens(device)
    return EnrollPairResponse(
        device_id=device.device_id,
        child_id=device.child_id,
        hostname=device.hostname,
        os_version=device.os_version,
        access_token=access_token,
        refresh_token=refresh_token,
        hmac_secret=derive_child_hmac_secret(device.child_id),
        token_type="bearer",
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        policy_version=policy.version,
    )


@router.post("/refresh", response_model=DeviceRefreshResponse)
@limiter.limit(settings.ENROLL_REFRESH_RATE_LIMIT)
def refresh_device_tokens(
    payload: DeviceRefreshRequest,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> DeviceRefreshResponse:
    """Làm mới cặp JWT token cho thiết bị kèm kiểm định phần cứng."""
    try:
        claims = decode_token(payload.refresh_token, expected_type="refresh")
    except TokenExpiredError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "TOKEN_EXPIRED",
                "message": "Refresh token thiết bị đã hết hạn.",
            },
        ) from exc
    except TokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "INVALID_TOKEN",
                "message": "Refresh token thiết bị không hợp lệ.",
            },
        ) from exc

    provided_fp: str | None = None
    if payload.device_fingerprint is not None:
        try:
            provided_fp = normalize_sha256_hex(
                payload.device_fingerprint, reject_all_zero=True
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={
                    "error_code": "INVALID_DEVICE_FINGERPRINT",
                    "message": "device_fingerprint không hợp lệ.",
                },
            ) from exc

    # A valid refresh token can receive deletion instructions even after
    # its device row has been removed. Never issue another access token.
    digest = ProfileRemoval.digest(str(claims.get("device_id", "")))
    if claims.get("role") == "device" and db.get(ProfileRemoval, digest):
        raise HTTPException(
            status_code=410, detail={"error_code": "PROFILE_REMOVED"}
        )
    device = resolve_device_from_payload(
        db, claims, device_fingerprint_header=provided_fp
    )
    old_jti = claims.get("jti")
    raw_exp = claims.get("exp")
    exp_dt = (
        datetime.fromtimestamp(int(str(raw_exp)), tz=UTC)
        if isinstance(raw_exp, (int, float))
        else None
    )
    _revoke_jti(
        db,
        old_jti if isinstance(old_jti, str) else None,
        expires_at=exp_dt,
    )
    db.commit()
    access_token, refresh_token = _issue_device_tokens(device)
    return DeviceRefreshResponse(
        device_id=device.device_id,
        child_id=device.child_id,
        access_token=access_token,
        refresh_token=refresh_token,
        hmac_secret=derive_child_hmac_secret(device.child_id),
        token_type="bearer",
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )


@router.get("/devices", response_model=list[DeviceResponse])
def list_paired_devices(
    current_user: Annotated[User, Depends(get_current_parent)],
    db: Annotated[Session, Depends(get_db)],
    child_id: Annotated[int | None, Query(gt=0)] = None,
) -> list[DeviceResponse]:
    """Liệt kê các thiết bị đã ghép đôi thuộc quyền quản lý của phụ huynh."""
    query = db.query(Device).join(Child, Device.child_id == Child.id)
    if child_id is not None:
        get_owned_child_or_403(db, child_id, current_user)
        query = query.filter(Device.child_id == child_id)
    elif current_user.role != USER_ROLE_ADMIN:
        query = query.filter(Child.parent_id == current_user.id)

    devices = query.order_by(Device.id.asc()).all()
    return [DeviceResponse.model_validate(d) for d in devices]


@router.delete("/devices/{device_id}")
async def unpair_device(
    device_id: str,
    request: Request,
    current_user: Annotated[User, Depends(get_current_parent)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, str]:
    """Xóa/hủy ghép đôi thiết bị (chống IDOR) để cho phép ghép đôi lại."""
    query = (
        db.query(Device)
        .join(Child, Device.child_id == Child.id)
        .filter(Device.device_id == device_id)
    )
    if current_user.role != USER_ROLE_ADMIN:
        query = query.filter(Child.parent_id == current_user.id)
    device = query.first()
    if device is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error_code": "DEVICE_NOT_FOUND",
                "message": "Không tìm thấy thiết bị thuộc quyền quản lý.",
            },
        )

    record_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action="UNPAIR_DEVICE",
        target_child_id=device.child_id,
        old_value=json.dumps(
            {"device_id": device.device_id, "hostname": device.hostname},
            ensure_ascii=False,
        ),
        ip_address=extract_client_ip(request),
    )
    db.delete(device)
    db.commit()
    from server.app.api.v1.ws import manager

    await manager.close_device_sockets(device_id)
    return {"message": "Đã hủy ghép đôi thiết bị.", "device_id": device_id}
