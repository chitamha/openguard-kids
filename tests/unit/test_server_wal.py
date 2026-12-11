"""
Unit Tests for Server Initialization & SQLite WAL Mode (PoC 3).
"""

import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy import event as sa_event
from sqlalchemy.orm import sessionmaker

from server.app.db.base import Base
from server.app.db.session import SessionLocal, get_db, set_sqlite_pragma
from server.app.main import app
from server.app.models.child import Child
from server.app.models.device import Device
from server.app.models.event import Event
from server.app.models.user import User

client = TestClient(app)


def test_root_endpoint():
    """Verifies that the root endpoint returns server metadata."""
    response = client.get("/")
    assert response.status_code == 200
    data = response.json()
    assert data["health_check"] == "/health"
    assert data["docs_url"] == "/docs"


def test_health_check_wal_active():
    """Verifies that the /health endpoint returns 200 OK
    and confirms SQLite is in WAL mode.
    """
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["database"]["is_wal_active"] is True
    assert data["database"]["journal_mode"] == "wal"


def test_health_check_handles_db_error():
    """Verifies that /health gracefully reports unhealthy status
    when DB fails.
    """

    class BrokenSession:
        def execute(self, *_args, **_kwargs):
            raise RuntimeError("Simulated database failure")

    def override_broken_db():
        yield BrokenSession()

    app.dependency_overrides[get_db] = override_broken_db
    try:
        response = client.get("/health")
        assert response.status_code == 503
        data = response.json()
        assert data["status"] == "unhealthy"
        assert "Simulated database failure" in data["error"]
    finally:
        app.dependency_overrides.pop(get_db, None)


def test_sqlite_wal_pragma_directly():
    """Directly verifies database session executes with WAL,
    synchronous=NORMAL, and foreign_keys=ON.
    """
    with SessionLocal() as session:
        mode = session.execute(text("PRAGMA journal_mode;")).scalar()
        sync_mode = session.execute(text("PRAGMA synchronous;")).scalar()
        fk_enabled = session.execute(text("PRAGMA foreign_keys;")).scalar()
        assert str(mode).lower() == "wal"
        assert sync_mode == 1  # 1 == NORMAL
        assert fk_enabled == 1


def test_database_tables_created():
    """Verifies that all 8 tables are created successfully
    in the SQLite WAL database.
    """
    with SessionLocal() as session:
        result = session.execute(
            text("SELECT name FROM sqlite_master WHERE type='table';")
        ).fetchall()
        tables = [row[0] for row in result]
        expected_tables = (
            "users",
            "children",
            "devices",
            "policies",
            "domain_rules",
            "events",
            "child_requests",
            "audit_logs",
        )
        for tbl in expected_tables:
            assert tbl in tables, (
                f"Expected table '{tbl}' not found in database."
            )


def test_sqlite_wal_concurrent_read_write(tmp_path: Path):
    """
    Verifies smooth concurrent read/write in SQLite WAL mode:
    simulates Agent heartbeat/event writes running simultaneously with
    Dashboard read queries across separate connections
    without 'database is locked'.
    """
    db_file = tmp_path / "wal_concurrency.db"
    wal_engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False, "timeout": 5.0},
    )
    sa_event.listen(wal_engine, "connect", set_sqlite_pragma)
    Base.metadata.create_all(bind=wal_engine)
    TestSessionLocal = sessionmaker(
        autocommit=False, autoflush=False, bind=wal_engine
    )

    try:
        with TestSessionLocal() as setup_db:
            assert (
                str(
                    setup_db.execute(text("PRAGMA journal_mode;")).scalar()
                ).lower()
                == "wal"
            )
            user = User(
                email="parent_wal@example.com",
                password_hash="hash",
                full_name="Parent WAL",
            )
            setup_db.add(user)
            setup_db.flush()
            child = Child(parent_id=user.id, name="An", age=10)
            setup_db.add(child)
            setup_db.flush()
            device = Device(
                device_id="dev_wal_01",
                child_id=child.id,
                hostname="DESKTOP-AN",
                fingerprint_hash="a" * 64,
            )
            setup_db.add(device)
            setup_db.commit()
            child_id = child.id

        write_count = 30
        reader_threads = 3
        barrier = threading.Barrier(1 + reader_threads)

        def writer_worker() -> int:
            barrier.wait()
            for idx in range(write_count):
                with TestSessionLocal() as db:
                    db.add(
                        Event(
                            device_id="dev_wal_01",
                            child_id=child_id,
                            event_type="app_usage",
                            subject=f"app_{idx}.exe",
                            duration_sec=60,
                        )
                    )
                    db.commit()
            return write_count

        def reader_worker() -> list[int]:
            barrier.wait()
            counts: list[int] = []
            for _ in range(write_count):
                with TestSessionLocal() as db:
                    total = (
                        db.query(Event)
                        .filter(Event.device_id == "dev_wal_01")
                        .count()
                    )
                    counts.append(total)
            return counts

        with ThreadPoolExecutor(max_workers=1 + reader_threads) as executor:
            writer_future = executor.submit(writer_worker)
            reader_futures = [
                executor.submit(reader_worker) for _ in range(reader_threads)
            ]

            assert writer_future.result() == write_count
            for rf in reader_futures:
                observed = rf.result()
                assert len(observed) == write_count
                assert all(c >= 0 for c in observed)

        with TestSessionLocal() as verify_db:
            final_count = (
                verify_db.query(Event)
                .filter(Event.device_id == "dev_wal_01")
                .count()
            )
            assert final_count == write_count
    finally:
        wal_engine.dispose()
