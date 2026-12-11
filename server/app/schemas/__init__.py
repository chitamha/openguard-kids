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
from server.app.schemas.report import (
    ChildReportResponse,
    DailyUsagePoint,
    ReportPeriod,
    TopSubjectItem,
)

__all__ = [
    "AuditLogResponse",
    "ChildCreateRequest",
    "ChildEventsSummaryResponse",
    "ChildReportResponse",
    "ChildResponse",
    "ChildUpdateRequest",
    "DailyUsagePoint",
    "EraseChildDataResponse",
    "EventBatchRequest",
    "EventBatchResponse",
    "EventItemRequest",
    "EventResponse",
    "LoginRequest",
    "PolicyResponse",
    "PolicyUpdateRequest",
    "RegisterRequest",
    "ReportPeriod",
    "TokenResponse",
    "TopSubjectItem",
    "UserResponse",
    "compress_schedule_matrix",
    "decompress_schedule_matrix",
]
