"""
Unit Tests for 8 SQLAlchemy 2.0 ORM Models,
NT2 Data Minimization, and Cascade Delete.
"""

from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy import event as sa_event
from sqlalchemy.orm import sessionmaker

from server.app.db.base import Base
from server.app.db.session import set_sqlite_pragma
from server.app.models import (
    AuditLog,
    Child,
    ChildRequest,
    Device,
    DomainRule,
    Event,
    Policy,
    User,
)


def _create_isolated_session(tmp_path: Path):
    db_file = tmp_path / "models_test.db"
    test_engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False},
    )
    sa_event.listen(test_engine, "connect", set_sqlite_pragma)
    Base.metadata.create_all(bind=test_engine)
    TestSessionLocal = sessionmaker(
        autocommit=False, autoflush=False, bind=test_engine
    )
    return test_engine, TestSessionLocal


def test_create_all_eight_orm_models(tmp_path: Path):
    """Verifies all 8 ORM models can be created, persisted, and queried."""
    test_engine, TestSessionLocal = _create_isolated_session(tmp_path)
    try:
        with TestSessionLocal() as db:
            user = User(
                email="parent@example.com",
                password_hash="argon2id$hash",
                full_name="Nguyen Van A",
            )
            db.add(user)
            db.flush()

            child = Child(parent_id=user.id, name="Be An", age=11)
            db.add(child)
            db.flush()

            device = Device(
                device_id="dev_01",
                child_id=child.id,
                hostname="AN-LAPTOP",
                fingerprint_hash="f" * 64,
            )
            policy = Policy(
                child_id=child.id, version=1, daily_limit_minutes=120
            )
            rule = DomainRule(
                domain="tiktok.com", category="social", is_blocked=True
            )
            req = ChildRequest(
                child_id=child.id,
                request_type="more_time",
                reason="Can lam bai tap",
                requested_minutes=15,
            )
            audit = AuditLog(
                actor_id=user.id,
                actor_email=user.email,
                action="UPDATE_POLICY",
                target_child_id=child.id,
                old_value="120",
                new_value="90",
            )
            db.add_all([device, policy, rule, req, audit])
            db.flush()

            ev = Event(
                device_id=device.device_id,
                child_id=child.id,
                event_type="app_usage",
                subject="code.exe",
                duration_sec=300,
            )
            db.add(ev)
            db.commit()

            assert db.query(User).count() == 1
            assert db.query(Child).count() == 1
            assert db.query(Device).count() == 1
            assert db.query(Policy).count() == 1
            assert db.query(DomainRule).count() == 1
            assert db.query(Event).count() == 1
            assert db.query(ChildRequest).count() == 1
            assert db.query(AuditLog).count() == 1
    finally:
        test_engine.dispose()


def test_event_model_nt2_data_minimization():
    """Verifies NT2: Event table never stores full URLs,
    window titles, keystrokes, or screenshots.
    """
    columns = set(Event.__table__.columns.keys())
    assert columns == {
        "id",
        "device_id",
        "child_id",
        "event_type",
        "policy_id",
        "subject",
        "duration_sec",
        "timestamp",
    }
    forbidden = {
        "url",
        "full_url",
        "query_string",
        "window_title",
        "title",
        "keystrokes",
        "screenshot",
    }
    assert columns.isdisjoint(forbidden)


def test_cascade_delete_on_device_and_user(tmp_path: Path):
    """Verifies deleting a Device auto-deletes its Events,
    and deleting a User cascades cleanly.
    """
    test_engine, TestSessionLocal = _create_isolated_session(tmp_path)
    try:
        with TestSessionLocal() as db:
            user = User(
                email="cascade@example.com",
                password_hash="hash",
                full_name="Parent",
            )
            db.add(user)
            db.flush()

            child = Child(parent_id=user.id, name="Minh", age=9)
            db.add(child)
            db.flush()

            dev1 = Device(
                device_id="dev_c1",
                child_id=child.id,
                hostname="PC-1",
                fingerprint_hash="1" * 64,
            )
            dev2 = Device(
                device_id="dev_c2",
                child_id=child.id,
                hostname="PC-2",
                fingerprint_hash="2" * 64,
            )
            policy = Policy(child_id=child.id)
            req = ChildRequest(
                child_id=child.id,
                request_type="unblock",
                reason="Hoc Toan",
                target_subject="khanacademy.org",
            )
            db.add_all([dev1, dev2, policy, req])
            db.flush()

            db.add_all(
                [
                    Event(
                        device_id="dev_c1",
                        child_id=child.id,
                        event_type="app_usage",
                        subject="chrome.exe",
                        duration_sec=60,
                    ),
                    Event(
                        device_id="dev_c2",
                        child_id=child.id,
                        event_type="web_blocked",
                        subject="tiktok.com",
                        duration_sec=0,
                    ),
                ]
            )
            db.commit()

            # Delete dev1 -> only dev1's event is deleted;
            # child and dev2 remain
            db.delete(dev1)
            db.commit()
            assert db.query(Device).count() == 1
            assert db.query(Event).count() == 1
            remaining_event = db.query(Event).first()
            assert remaining_event is not None
            assert remaining_event.device_id == "dev_c2"
            assert db.query(Child).count() == 1

            # Delete user -> cascades through child,
            # remaining device, policy, request, event
            db.delete(user)
            db.commit()
            assert db.query(User).count() == 0
            assert db.query(Child).count() == 0
            assert db.query(Device).count() == 0
            assert db.query(Policy).count() == 0
            assert db.query(ChildRequest).count() == 0
            assert db.query(Event).count() == 0
    finally:
        test_engine.dispose()
