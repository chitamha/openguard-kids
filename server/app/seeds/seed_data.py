"""Tạo dữ liệu Dashboard bằng python -m server.app.seeds.seed_data."""

import hashlib
import json
import secrets
from datetime import datetime, timedelta

from sqlalchemy import text
from sqlalchemy.orm import Session

from server.app.api.v1.auth import record_audit_log
from server.app.api.v1.policy import create_signed_policy_row
from server.app.core.domain_seed import (
    default_policy_limits_for_age,
    seed_domains_from_file,
)
from server.app.core.security import hash_password
from server.app.db.base import utc_now
from server.app.db.session import SessionLocal, initialize_database
from server.app.models import Child, ChildRequest, Device, Event, User
from server.app.schemas.auth import USER_ROLE_CHILD_VIEW, USER_ROLE_PARENT

PARENT_EMAIL = "parent.demo@example.com"
CHILD_EMAIL = "child.demo@example.com"
DEVICE_ID = "ogk-demo-laptop"


def _add_activity(db: Session, device: Device, now: datetime) -> None:
    """Bổ sung những ngày còn thiếu, giữ dữ liệu của các lần demo trước."""
    midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
    existing = {
        timestamp.date()
        for (timestamp,) in db.query(Event.timestamp).filter(
            Event.device_id == device.device_id,
            Event.timestamp >= midnight - timedelta(days=6),
        )
    }
    for offset in range(7):
        day = midnight - timedelta(days=offset)
        if day.date() in existing:
            continue
        # Các phiên học nối tiếp nhau, thời lượng tính bằng phút.
        activities = [
            ("app_usage", "WINWORD.EXE", 12 + offset),
            ("web_usage", "vi.khanacademy.org", 8 + offset % 3),
            ("web_blocked", "tiktok.com", 0),
            ("app_usage", "Code.exe", 15 + offset % 4),
            ("web_usage", "vi.wikipedia.org", 5),
            ("web_blocked", "facebook.com", 0),
            ("web_usage", "duolingo.com", 4),
        ]
        end = min(now, day + timedelta(hours=13, minutes=30))
        for event_type, subject, minutes in reversed(activities):
            db.add(
                Event(
                    device_id=device.device_id,
                    child_id=device.child_id,
                    event_type=event_type,
                    subject=subject,
                    duration_sec=minutes * 60,
                    timestamp=end,
                )
            )
            end = max(day, end - timedelta(minutes=minutes, seconds=30))


def _add_requests(
    db: Session, parent: User, child: Child, now: datetime
) -> None:
    examples = [
        ("approved", "Con xin thêm giờ để nộp bài Toán.", "", 15),
        ("rejected", "Con muốn xem video trên TikTok.", "tiktok.com", 0),
        ("pending", "Con cần làm xong bài thuyết trình.", "", 20),
        ("pending", "Nhóm lớp gửi bài tập ở đây.", "facebook.com", 0),
    ]
    for index, (status, reason, domain, minutes) in enumerate(examples):
        created = now - timedelta(hours=(3 - index) * 12, minutes=10)
        request = ChildRequest(
            child_id=child.id,
            request_type="unblock" if domain else "more_time",
            reason=reason,
            requested_minutes=minutes,
            target_subject=domain,
            status=status,
            created_at=created,
        )
        db.add(request)
        db.flush()
        if status == "pending":
            continue
        request.resolved_at = created + timedelta(minutes=5)
        if status == "approved":
            request.granted_minutes = minutes
            request.parent_response = "Được, con nhớ nộp bài đúng giờ nhé."
        else:
            request.parent_response = "Mình cùng xem sau giờ học nhé."
        log = record_audit_log(
            db,
            actor_id=parent.id,
            actor_email=parent.email,
            action=f"RESOLVE_CHILD_REQUEST_{status.upper()}",
            target_child_id=child.id,
            old_value=json.dumps({"status": "pending"}),
            new_value=json.dumps({"request_id": request.id, "status": status}),
            ip_address="127.0.0.1",
        )
        log.timestamp = request.resolved_at


def seed_demo(db: Session, now: datetime) -> dict[str, str]:
    """Khởi tạo một gia đình mẫu, chỉ trả mật khẩu khi vừa tạo tài khoản."""
    users = db.query(User).filter(User.email.in_([PARENT_EMAIL, CHILD_EMAIL]))
    device = db.query(Device).filter_by(device_id=DEVICE_ID).one_or_none()
    if device is not None:
        parent = users.filter_by(email=PARENT_EMAIL).one_or_none()
        viewer = users.filter_by(email=CHILD_EMAIL).one_or_none()
        if (
            parent is None
            or viewer is None
            or device.child.parent_id != parent.id
            or viewer.linked_child_id != device.child_id
        ):
            raise ValueError("Thiết bị demo đã thuộc hồ sơ khác.")
        _add_activity(db, device, now)
        return {}
    if users.first() is not None:
        raise ValueError("Email demo đã được sử dụng. Hãy chọn DB demo riêng.")

    passwords = {
        PARENT_EMAIL: secrets.token_urlsafe(15),
        CHILD_EMAIL: secrets.token_urlsafe(15),
    }
    created = now - timedelta(days=7)
    parent = User(
        email=PARENT_EMAIL,
        full_name="Nguyễn Minh Tâm",
        password_hash=hash_password(passwords[PARENT_EMAIL]),
        role=USER_ROLE_PARENT,
        created_at=created,
    )
    db.add(parent)
    db.flush()
    child = Child(
        parent_id=parent.id, name="Minh An", age=10, created_at=created
    )
    db.add(child)
    db.flush()
    db.add(
        User(
            email=CHILD_EMAIL,
            full_name=child.name,
            password_hash=hash_password(passwords[CHILD_EMAIL]),
            role=USER_ROLE_CHILD_VIEW,
            linked_child_id=child.id,
            created_at=created,
        )
    )
    device = Device(
        child_id=child.id,
        device_id=DEVICE_ID,
        hostname="LAPTOP-MINH-AN",
        fingerprint_hash=hashlib.sha256(DEVICE_ID.encode()).hexdigest(),
        created_at=created,
        last_heartbeat=now,
    )
    db.add(device)
    db.flush()
    daily, weekend = default_policy_limits_for_age(child.age)
    create_signed_policy_row(
        db,
        child_id=child.id,
        daily_limit_minutes=daily,
        weekend_limit_minutes=weekend,
        schedule_matrix=("0" * 12 + "1" * 30 + "0" * 6) * 7,
    )
    seed_domains_from_file(
        db, parent_id=parent.id, child_id=child.id, child_age=child.age
    )
    _add_activity(db, device, now)
    _add_requests(db, parent, child, now)
    return passwords


def main() -> None:
    initialize_database()
    with SessionLocal.begin() as db:
        # Serialize two CLI runs before checking the demo identities.
        db.execute(text("BEGIN IMMEDIATE"))
        passwords = seed_demo(db, utc_now())
    print("Demo ready: /dashboard/login")
    for email, password in passwords.items():
        print(f"{email}  {password}")
    if not passwords:
        print("Existing demo accounts retained. Use the original passwords.")


if __name__ == "__main__":
    main()
