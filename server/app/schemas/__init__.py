"""Gói chứa các Pydantic schema của máy chủ."""

from server.app.schemas.auth import (
    LoginRequest,
    RegisterRequest,
    TokenResponse,
    UserResponse,
)
from server.app.schemas.event import (
    ChildEventsSummaryResponse,
    EraseChildDataResponse,
    EventBatchRequest,
    EventBatchResponse,
    EventItemRequest,
    EventResponse,
)
from server.app.schemas.policy import (
    AuditLogResponse,
    ChildCreateRequest,
    ChildResponse,
    ChildUpdateRequest,
    PolicyResponse,
    PolicyUpdateRequest,
    compress_schedule_matrix,
    decompress_schedule_matrix,
)

__all__ = [
    "AuditLogResponse",
    "ChildCreateRequest",
    "ChildEventsSummaryResponse",
    "ChildResponse",
    "ChildUpdateRequest",
    "EraseChildDataResponse",
    "EventBatchRequest",
    "EventBatchResponse",
    "EventItemRequest",
    "EventResponse",
    "LoginRequest",
    "PolicyResponse",
    "PolicyUpdateRequest",
    "RegisterRequest",
    "TokenResponse",
    "UserResponse",
    "compress_schedule_matrix",
    "decompress_schedule_matrix",
]
