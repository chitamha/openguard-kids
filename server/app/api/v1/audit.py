"""
API Truy xuất Nhật ký Kiểm toán AuditLog (NT5, F4):
Trả về thông tin thay đổi cấu hình (ai, lúc nào, IP nào, giá trị cũ/mới)
với kiểm soát phân quyền 3 vai trò (parent, child-view, admin) & thiết bị.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy import or_
from sqlalchemy.orm import Session

from server.app.api.v1.auth import (
    authorize_child_read_or_403,
    get_current_actor,
)
from server.app.db.session import get_db
from server.app.models.audit_log import AuditLog
from server.app.models.child import Child
from server.app.models.device import Device
from server.app.models.user import User
from server.app.schemas.auth import USER_ROLE_ADMIN, USER_ROLE_CHILD_VIEW
from server.app.schemas.policy import AuditLogResponse

router = APIRouter(prefix="/audit", tags=["Audit Logs (NT5)"])


class AuditLogPageResponse(BaseModel):
    """Danh sách nhật ký kiểm toán có phân trang."""

    total: int
    limit: int
    offset: int
    items: list[AuditLogResponse]


@router.get("", response_model=AuditLogPageResponse)
def list_audit_logs(
    actor: Annotated[
        tuple[User | None, Device | None], Depends(get_current_actor)
    ],
    db: Annotated[Session, Depends(get_db)],
    child_id: Annotated[int | None, Query(gt=0)] = None,
    action: Annotated[str | None, Query(max_length=60)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> AuditLogPageResponse:
    """Liệt kê nhật ký AuditLog cô lập theo quyền sở hữu chống IDOR."""
    user, device = actor
    query = db.query(AuditLog)

    if child_id is not None:
        authorize_child_read_or_403(db, child_id, actor)
        query = query.filter(AuditLog.target_child_id == child_id)
    elif device is not None:
        query = query.filter(AuditLog.target_child_id == device.child_id)
    else:
        assert user is not None
        if user.role == USER_ROLE_CHILD_VIEW:
            if (
                user.linked_child_id is None
                or db.query(Child.id)
                .filter(Child.id == user.linked_child_id)
                .first()
                is None
            ):
                return AuditLogPageResponse(
                    total=0, limit=limit, offset=offset, items=[]
                )
            query = query.filter(
                AuditLog.target_child_id == user.linked_child_id
            )
        elif user.role != USER_ROLE_ADMIN:
            owned_ids = [
                int(row[0])
                for row in db.query(Child.id)
                .filter(Child.parent_id == user.id)
                .all()
            ]
            if owned_ids:
                query = query.filter(
                    or_(
                        AuditLog.actor_id == user.id,
                        AuditLog.target_child_id.in_(owned_ids),
                    )
                )
            else:
                query = query.filter(AuditLog.actor_id == user.id)

    if action is not None and action.strip():
        query = query.filter(AuditLog.action == action.strip().upper())

    total = int(query.count())
    rows = (
        query.order_by(AuditLog.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return AuditLogPageResponse(
        total=total,
        limit=limit,
        offset=offset,
        items=[AuditLogResponse.model_validate(row) for row in rows],
    )
