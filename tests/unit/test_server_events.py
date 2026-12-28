"""
Unit Tests cho nhiệm vụ ngày 04/12/2026 (TV3 - Chí Tâm):
- Thu thập sự kiện theo lô Idempotent (/api/v1/events/batch) & khử trùng
- Kiểm định nguyên tắc NT2 (422 nếu chứa URL path/query, window title...)
- API 'Xóa toàn bộ dữ liệu của con tôi' (F3) & chống IDOR
- Tác vụ nền xóa vĩnh viễn sự kiện quá 90 ngày (Nghị định 13/2023/NĐ-CP)
- Khung Web Dashboard (/dashboard, /dashboard/login, static CSS/JS) & Deploy
"""

import asyncio
import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import create_engine
from sqlalchemy import event as sa_event
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from server.app.api.v1.auth import login_rate_limiter
from server.app.api.v1.enroll import enrollment_pin_store
from server.app.core.cleanup_tasks import (
    purge_expired_events,
    run_cleanup_once,
    run_periodic_cleanup,
)
from server.app.db.base import Base
from server.app.db.session import get_db, set_sqlite_pragma
from server.app.main import app
from server.app.models.audit_log import AuditLog
from server.app.models.child import Child
from server.app.models.event import Event
from server.app.models.event_batch import EventBatch
from server.app.models.request import ChildRequest
from server.app.schemas.event import EventBatchRequest, EventItemRequest

ROOT_DIR = Path(__file__).resolve().parents[2]
FP_DEV_1 = "e1" * 32
FP_DEV_2 = "f2" * 32
VALID_HASH = "a1" * 32


@pytest.fixture
def events_env(
    tmp_path: Path,
) -> Iterator[tuple[TestClient, sessionmaker[Session]]]:
    """Tạo CSDL SQLite WAL cô lập và TestClient HTTPS cho kiểm thử sự kiện."""
    db_file = tmp_path / "events_test.db"
    test_engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False},
    )
    sa_event.listen(test_engine, "connect", set_sqlite_pragma)
    Base.metadata.create_all(bind=test_engine)
    TestSessionLocal = sessionmaker(
        autocommit=False, autoflush=False, bind=test_engine
    )

    def override_get_db() -> Iterator[Session]:
        with TestSessionLocal() as db:
            yield db

    app.dependency_overrides[get_db] = override_get_db
    login_rate_limiter.clear()
    enrollment_pin_store.clear()
    try:
        with TestClient(app, base_url="https://testserver") as client:
            yield client, TestSessionLocal
    finally:
        login_rate_limiter.clear()
        enrollment_pin_store.clear()
        app.dependency_overrides.pop(get_db, None)
        test_engine.dispose()


def _setup_parent_child_device(
    client: TestClient,
    *,
    email: str,
    child_name: str,
    fingerprint: str,
    hostname: str,
) -> tuple[dict[str, str], int, str, dict[str, str]]:
    reg_res = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": "StrongPassword123!",
            "full_name": "Parent Test",
        },
    )
    assert reg_res.status_code == 201
    login_res = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "StrongPassword123!"},
    )
    assert login_res.status_code == 200
    parent_headers = {
        "Authorization": f"Bearer {login_res.json()['access_token']}"
    }

    child_res = client.post(
        "/api/v1/policy/children",
        json={"name": child_name, "age": 11},
        headers=parent_headers,
    )
    assert child_res.status_code == 201
    child_id = int(child_res.json()["id"])

    pin_res = client.post(
        "/api/v1/enroll/pin",
        json={"child_id": child_id, "device_name": hostname},
        headers=parent_headers,
    )
    assert pin_res.status_code == 200
    pair_res = client.post(
        "/api/v1/enroll/pair",
        json={
            "pin_code": pin_res.json()["pin_code"],
            "device_fingerprint": fingerprint,
            "hostname": hostname,
        },
    )
    assert pair_res.status_code == 200
    pair_data = pair_res.json()
    client.cookies.clear()
    device_headers = {
        "Authorization": f"Bearer {pair_data['access_token']}",
        "X-Device-Fingerprint": fingerprint,
    }
    return parent_headers, child_id, pair_data["device_id"], device_headers


def test_event_schema_nt2_validation_and_rejection() -> None:
    """Kiểm tra schema NT2: chấp nhận metadata sạch, từ chối mọi rò rỉ."""
    # Chấp nhận payload hợp lệ cho ứng dụng và tên miền FQDN thuần
    batch_no_dev = EventBatchRequest(
        idempotency_key="batch-uuid-002",
        device_id=None,
        events=[
            EventItemRequest(
                event_type="app_active",
                subject="notepad.exe",
                duration_sec=60,
                timestamp=datetime(2026, 12, 4, 14, 0),
                sha256=None,
            )
        ],
    )
    assert batch_no_dev.device_id is None
    assert batch_no_dev.events[0].sha256 is None

    batch = EventBatchRequest(
        idempotency_key="  batch-uuid-001  ",
        device_id="  dev_01  ",
        events=[
            EventItemRequest(
                event_type="APP_USAGE",
                subject="code.exe",
                duration_sec=300,
                timestamp=datetime(2026, 12, 4, 15, 0, tzinfo=UTC),
            ),
            EventItemRequest(
                event_type="app_blocked",
                subject="game.exe",
                duration_sec=0,
                sha256=VALID_HASH.upper(),
            ),
            EventItemRequest(
                event_type="web_blocked",
                subject="TIKTOK.COM",
                duration_sec=0,
            ),
            EventItemRequest(
                event_type="screen_locked",
                subject="workstation",
                duration_sec=0,
            ),
            EventItemRequest(
                event_type="clock_tampered",
                subject="system_clock",
                duration_sec=0,
            ),
            EventItemRequest(
                event_type="app_blocked",
                subject="notepad++.exe",
                duration_sec=0,
            ),
            EventItemRequest(
                event_type="app_active",
                subject="Discord_Setup_(x64).exe",
                duration_sec=15,
            ),
            EventItemRequest(
                event_type="app_usage",
                subject="_launcher[1].exe",
                duration_sec=30,
            ),
        ],
    )
    assert batch.idempotency_key == "batch-uuid-001"
    assert batch.device_id == "dev_01"
    assert batch.events[0].event_type == "app_usage"
    assert batch.events[1].sha256 == VALID_HASH
    assert batch.events[2].subject == "tiktok.com"
    assert batch.events[3].event_type == "screen_locked"
    assert batch.events[4].event_type == "clock_tampered"
    assert batch.events[5].subject == "notepad++.exe"

    # Từ chối các trường vi phạm NT2 (dù đặt ở cấp gốc, cấp item hay lồng)
    forbidden_samples: list[dict[str, Any]] = [
        {
            "idempotency_key": "k1",
            "events": [
                {
                    "event_type": "web_blocked",
                    "subject": "youtube.com",
                    "window_title": "Private Video - Chrome",
                }
            ],
        },
        {
            "idempotency_key": "k2",
            "full_url": "https://google.com/search?q=secret",
            "events": [{"event_type": "app_usage", "subject": "chrome.exe"}],
        },
        {
            "idempotency_key": "k3",
            "events": [
                {
                    "event_type": "app_usage",
                    "subject": "chrome.exe",
                    "extra_meta": [{"query_string": "q=abc"}],
                }
            ],
        },
    ]
    for sample in forbidden_samples:
        with pytest.raises(ValidationError, match="INVALID_PAYLOAD_STRUCTURE"):
            EventBatchRequest.model_validate(sample)

    # Từ chối các biến thể subject vi phạm NT2 hoặc định dạng sai
    bad_items: list[dict[str, Any]] = [
        {"event_type": "keylogger", "subject": "notepad.exe"},
        {"event_type": "app_usage", "subject": "   "},
        {"event_type": "web_blocked", "subject": "https://tiktok.com"},
        {"event_type": "web_blocked", "subject": "youtube.com/watch?v=123"},
        {"event_type": "web_blocked", "subject": "google.com?q=secret"},
        {"event_type": "app_usage", "subject": r"C:\Windows\notepad.exe"},
        {"event_type": "app_usage", "subject": "Tin nhan mat - Chrome"},
        {"event_type": "web_blocked", "subject": "localhost"},
        {"event_type": "app_usage", "subject": ".hidden-invalid"},
        {
            "event_type": "app_blocked",
            "subject": "bad.exe",
            "sha256": "not-sha256",
        },
    ]
    for item in bad_items:
        with pytest.raises(ValidationError, match="INVALID_PAYLOAD_STRUCTURE"):
            EventItemRequest.model_validate(item)

    with pytest.raises(ValidationError, match="INVALID_PAYLOAD_STRUCTURE"):
        EventBatchRequest(
            idempotency_key="bad key with space",
            events=[EventItemRequest(event_type="app_usage", subject="a.exe")],
        )
    with pytest.raises(ValidationError, match="INVALID_PAYLOAD_STRUCTURE"):
        EventBatchRequest(
            idempotency_key="valid-key",
            device_id="   ",
            events=[EventItemRequest(event_type="app_usage", subject="a.exe")],
        )


def test_events_batch_idempotency_nt2_422_and_auth(
    events_env: tuple[TestClient, sessionmaker[Session]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Kiểm thử /events/batch: xác thực, từ chối 422 NT2 và khử trùng."""
    client, SessionLocal = events_env
    parent_hdrs, child_id, dev_id, dev_hdrs = _setup_parent_child_device(
        client,
        email="batch@ogk.vn",
        child_name="Be An",
        fingerprint=FP_DEV_1,
        hostname="AN-PC",
    )

    # 1. Thiếu token hoặc dùng nhầm token phụ huynh -> 401
    sample_payload = {
        "idempotency_key": "550e8400-e29b-41d4-a716-446655440000",
        "device_id": dev_id,
        "events": [
            {
                "event_type": "app_usage",
                "subject": "code.exe",
                "duration_sec": 180,
            },
            {
                "event_type": "web_blocked",
                "subject": "tiktok.com",
                "duration_sec": 0,
            },
        ],
    }
    unauth_res = client.post("/api/v1/events/batch", json=sample_payload)
    assert unauth_res.status_code == 401
    assert (
        client.post(
            "/api/v1/events/batch", json=sample_payload, headers=parent_hdrs
        ).status_code
        == 401
    )

    # 2. Sai device_id trong payload hoặc sai fingerprint -> 403
    mismatch_res = client.post(
        "/api/v1/events/batch",
        json={**sample_payload, "device_id": "dev_other_999"},
        headers=dev_hdrs,
    )
    assert mismatch_res.status_code == 403
    assert mismatch_res.json()["detail"]["error_code"] == "DEVICE_MISMATCH"

    bad_fp_res = client.post(
        "/api/v1/events/batch",
        json=sample_payload,
        headers={
            "Authorization": dev_hdrs["Authorization"],
            "X-Device-Fingerprint": FP_DEV_2,
        },
    )
    assert bad_fp_res.status_code == 403

    # 3. Từ chối 422 nếu payload vi phạm NT2 (URL path/query hoặc tiêu đề)
    for bad_event in (
        {"event_type": "web_blocked", "subject": "youtube.com/watch?v=abc"},
        {"event_type": "web_blocked", "subject": "google.com/search?q=kid"},
        {
            "event_type": "app_usage",
            "subject": "chrome.exe",
            "window_title": "Messenger - Chat",
        },
        {
            "event_type": "app_usage",
            "subject": "Facebook - Google Chrome",
        },
    ):
        bad_res = client.post(
            "/api/v1/events/batch",
            json={
                "idempotency_key": "bad-nt2-batch",
                "events": [bad_event],
            },
            headers=dev_hdrs,
        )
        assert bad_res.status_code == 422
        assert "INVALID_PAYLOAD_STRUCTURE" in bad_res.text

    # 4. Gửi lô hợp lệ lần 1 -> ACCEPTED (2 sự kiện)
    ok_res = client.post(
        "/api/v1/events/batch", json=sample_payload, headers=dev_hdrs
    )
    assert ok_res.status_code == 200
    ok_body = ok_res.json()
    assert ok_body["status"] == "ACCEPTED"
    assert ok_body["code"] == "BATCH_RECORDED"
    assert ok_body["accepted_count"] == 2
    assert ok_body["deduplicated"] is False
    assert ok_body["child_id"] == child_id

    # 5. Retry cùng idempotency_key -> 200 DUPLICATE_BATCH_IGNORED
    dup_res = client.post(
        "/api/v1/events/batch", json=sample_payload, headers=dev_hdrs
    )
    assert dup_res.status_code == 200
    dup_body = dup_res.json()
    assert dup_body["status"] == "DUPLICATE_BATCH_IGNORED"
    assert dup_body["code"] == "DUPLICATE_BATCH_IGNORED"
    assert dup_body["accepted_count"] == 0
    assert dup_body["deduplicated"] is True

    with SessionLocal() as db:
        assert db.query(Event).count() == 2
        assert db.query(EventBatch).count() == 1

    # 6. Mô phỏng tranh chấp IntegrityError đồng thời khi commit
    def raise_integrity_error(self: Session) -> None:
        raise IntegrityError("INSERT", {}, Exception("UNIQUE constraint"))

    monkeypatch.setattr(Session, "commit", raise_integrity_error)
    race_res = client.post(
        "/api/v1/events/batch",
        json={**sample_payload, "idempotency_key": "concurrent-race-key"},
        headers=dev_hdrs,
    )
    assert race_res.status_code == 200
    assert race_res.json()["code"] == "DUPLICATE_BATCH_IGNORED"
    monkeypatch.undo()


def test_events_query_idor_and_erase_my_child_data_f3(
    events_env: tuple[TestClient, sessionmaker[Session]],
) -> None:
    """Kiểm thử xem thống kê NT2/NT5, chống IDOR và API xóa dữ liệu F3."""
    client, SessionLocal = events_env
    parent_a_hdrs, child_a, _, dev_a_hdrs = _setup_parent_child_device(
        client,
        email="erase.a@ogk.vn",
        child_name="Be An",
        fingerprint=FP_DEV_1,
        hostname="AN-LAPTOP",
    )
    parent_b_hdrs, child_b, _, dev_b_hdrs = _setup_parent_child_device(
        client,
        email="erase.b@ogk.vn",
        child_name="Be Binh",
        fingerprint=FP_DEV_2,
        hostname="BINH-LAPTOP",
    )

    # Tạo thêm 1 trẻ nữa cho Phụ huynh A để kiểm thử xóa toàn bộ /my-data
    child_a2_res = client.post(
        "/api/v1/policy/children",
        json={"name": "Be Chi", "age": 8},
        headers=parent_a_hdrs,
    )
    assert child_a2_res.status_code == 201
    child_a2 = int(child_a2_res.json()["id"])

    # Nạp batch cho child_a và child_b + tạo ChildRequest cho child_a
    client.post(
        "/api/v1/events/batch",
        json={
            "idempotency_key": "child-a-batch-1",
            "events": [
                {
                    "event_type": "app_usage",
                    "subject": "code.exe",
                    "duration_sec": 600,
                },
                {
                    "event_type": "web_blocked",
                    "subject": "tiktok.com",
                    "duration_sec": 0,
                },
            ],
        },
        headers=dev_a_hdrs,
    )
    client.post(
        "/api/v1/events/batch",
        json={
            "idempotency_key": "child-b-batch-1",
            "events": [
                {
                    "event_type": "app_usage",
                    "subject": "word.exe",
                    "duration_sec": 300,
                }
            ],
        },
        headers=dev_b_hdrs,
    )
    with SessionLocal() as db:
        db.add(
            ChildRequest(
                child_id=child_a,
                request_type="more_time",
                reason="Xin 15p lam bai",
                requested_minutes=15,
            )
        )
        db.commit()

    # Phụ huynh A và thiết bị của A đều xem được dữ liệu (NT5)
    summary_parent = client.get(
        f"/api/v1/events/children/{child_a}", headers=parent_a_hdrs
    )
    assert summary_parent.status_code == 200
    assert summary_parent.json()["total_events"] == 2
    assert summary_parent.json()["total_active_seconds"] == 600
    assert summary_parent.json()["blocked_attempts"] == 1

    filtered_dev = client.get(
        f"/api/v1/events/children/{child_a}?event_type=web_blocked",
        headers=dev_a_hdrs,
    )
    assert filtered_dev.status_code == 200
    assert filtered_dev.json()["total_events"] == 1
    assert filtered_dev.json()["events"][0]["subject"] == "tiktok.com"

    # Chống IDOR: Phụ huynh B và Thiết bị B không được xem/xóa trẻ A
    assert (
        client.get(
            f"/api/v1/events/children/{child_a}", headers=parent_b_hdrs
        ).status_code
        == 403
    )
    assert (
        client.get(
            f"/api/v1/events/children/{child_a}", headers=dev_b_hdrs
        ).status_code
        == 403
    )
    assert (
        client.delete(
            f"/api/v1/events/children/{child_a}", headers=parent_b_hdrs
        ).status_code
        == 403
    )

    # Phụ huynh A gọi API 'Xóa toàn bộ dữ liệu của con tôi' cho child_a
    # đồng thời Agent A online nhận tín hiệu PURGE_LOCAL_DATA qua WebSocket
    dev_a_id = (
        client.get(
            f"/api/v1/enroll/devices?child_id={child_a}",
            headers=parent_a_hdrs,
        ).json()[0]["device_id"]
    )
    with client.websocket_connect(
        f"/ws/commands?client_type=agent&device_id={dev_a_id}",
        headers=dev_a_hdrs,
    ) as agent_a_ws:
        erase_res = client.delete(
            f"/api/v1/events/children/{child_a}",
            headers={**parent_a_hdrs, "X-Forwarded-For": "203.0.113.15"},
        )
        purge_frame = json.loads(agent_a_ws.receive_text())
        assert purge_frame["action"] == "PURGE_LOCAL_DATA"
        assert purge_frame["params"]["scope"] == "queues_only"
    assert erase_res.status_code == 200
    erase_body = erase_res.json()
    assert erase_body["child_id"] == child_a
    assert erase_body["deleted_events"] == 2
    assert erase_body["deleted_batches"] == 1
    assert erase_body["deleted_requests"] == 1
    assert erase_body["deleted_profile"] is False

    # Dữ liệu của child_b vẫn nguyên vẹn
    with SessionLocal() as db:
        assert db.query(Event).filter(Event.child_id == child_a).count() == 0
        assert db.query(Event).filter(Event.child_id == child_b).count() == 1
        assert db.query(Child).filter(Child.id == child_a).first() is not None
        assert (
            db.query(AuditLog)
            .filter(AuditLog.action == "ERASE_CHILD_DATA")
            .count()
            == 1
        )

    # Until the device confirms deletion, stale offline data cannot return.
    assert (
        client.post(
            "/api/v1/events/batch",
            json={
                "idempotency_key": "stale-batch-0001",
                "events": [
                    {
                        "event_type": "app_usage",
                        "subject": "old.exe",
                        "duration_sec": 5,
                    }
                ],
            },
            headers=dev_a_hdrs,
        ).status_code
        == 409
    )
    beat = {"status": "active", "quota_used_sec": 15, "policy_version": 0}
    sync = client.post("/api/v1/heartbeat", json=beat, headers=dev_a_hdrs)
    assert sync.status_code == 200
    pending_cmds = sync.json()["pending_commands"]
    assert pending_cmds[0]["command_id"] == purge_frame["command_id"]
    confirmed = client.post(
        "/api/v1/heartbeat",
        json={**beat, "acknowledged": [purge_frame["command_id"]]},
        headers=dev_a_hdrs,
    )
    assert confirmed.json()["pending_commands"] == []

    # Nạp lại dữ liệu cho child_a rồi test /my-data và delete_profile
    client.post(
        "/api/v1/events/batch",
        json={
            "idempotency_key": "child-a-batch-2",
            "events": [
                {
                    "event_type": "app_usage",
                    "subject": "python.exe",
                    "duration_sec": 120,
                }
            ],
        },
        headers=dev_a_hdrs,
    )
    my_data_res = client.delete(
        "/api/v1/events/my-data", headers=parent_a_hdrs
    )
    assert my_data_res.status_code == 200
    assert my_data_res.json()["deleted_events"] == 1
    assert my_data_res.json()["deleted_batches"] == 1

    # Tài khoản chưa có hồ sơ trẻ gọi /my-data -> trả 0 sạch sẽ
    no_child_reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": "nochild@ogk.vn",
            "password": "StrongPassword123!",
            "full_name": "No Child",
        },
    )
    assert no_child_reg.status_code == 201
    no_child_login = client.post(
        "/api/v1/auth/login",
        json={"email": "nochild@ogk.vn", "password": "StrongPassword123!"},
    )
    empty_erase = client.delete(
        "/api/v1/events/my-data",
        headers={
            "Authorization": f"Bearer {no_child_login.json()['access_token']}"
        },
    )
    assert empty_erase.status_code == 200
    assert empty_erase.json()["deleted_events"] == 0

    # Kiểm tra delete_profile=true xóa luôn hồ sơ trẻ child_a2
    del_prof_res = client.delete(
        f"/api/v1/events/children/{child_a2}?delete_profile=true",
        headers=parent_a_hdrs,
    )
    assert del_prof_res.status_code == 200
    assert del_prof_res.json()["deleted_profile"] is True
    with SessionLocal() as db:
        assert db.query(Child).filter(Child.id == child_a2).first() is None


def test_cleanup_tasks_90_day_retention_and_scheduler(
    events_env: tuple[TestClient, sessionmaker[Session]],
) -> None:
    """Kiểm thử xóa vĩnh viễn sự kiện quá 90 ngày (Nghị định 13/2023)."""
    client, SessionLocal = events_env
    _, child_id, dev_id, _ = _setup_parent_child_device(
        client,
        email="cleanup@ogk.vn",
        child_name="Be Minh",
        fingerprint=FP_DEV_1,
        hostname="MINH-PC",
    )

    fixed_now = datetime(2026, 12, 4, 12, 0, 0, tzinfo=UTC)
    expired_ts = fixed_now - timedelta(days=91)
    recent_ts = fixed_now - timedelta(days=89)

    with SessionLocal() as db:
        db.add_all(
            [
                Event(
                    device_id=dev_id,
                    child_id=child_id,
                    event_type="app_usage",
                    subject="old_app.exe",
                    duration_sec=100,
                    timestamp=expired_ts,
                ),
                Event(
                    device_id=dev_id,
                    child_id=child_id,
                    event_type="app_usage",
                    subject="recent_app.exe",
                    duration_sec=200,
                    timestamp=recent_ts,
                ),
                EventBatch(
                    idempotency_key="old-batch",
                    device_id=dev_id,
                    child_id=child_id,
                    event_count=1,
                    created_at=expired_ts,
                ),
                EventBatch(
                    idempotency_key="recent-batch",
                    device_id=dev_id,
                    child_id=child_id,
                    event_count=1,
                    created_at=recent_ts,
                ),
            ]
        )
        db.commit()

        with pytest.raises(ValueError, match="at least 1"):
            purge_expired_events(db, retention_days=0)

    # Chạy 1 lượt với now truyền dạng naive UTC để kiểm tra nhánh _to_utc_aware
    report_1 = run_cleanup_once(
        session_factory=SessionLocal,
        retention_days=90,
        now=fixed_now.replace(tzinfo=None),
    )
    assert report_1.deleted_events == 1
    assert report_1.deleted_batches == 1

    # Chạy lại ngay sau đó -> không còn bản ghi quá hạn (nhánh deleted == 0)
    report_2 = run_cleanup_once(
        session_factory=SessionLocal, retention_days=90, now=fixed_now
    )
    assert report_2.deleted_events == 0
    assert report_2.deleted_batches == 0

    with SessionLocal() as db:
        remaining = db.query(Event).all()
        assert len(remaining) == 1
        assert remaining[0].subject == "recent_app.exe"

    # Kiểm thử vòng lặp nền: 1 lần lỗi DB + TimeoutError -> vòng 2 OK & dừng
    calls = {"count": 0}

    def flaky_factory() -> Session:
        calls["count"] += 1
        if calls["count"] == 1:
            raise RuntimeError("Transient DB error")
        return SessionLocal()

    async def exercise_periodic_loop() -> None:
        stop_event = asyncio.Event()

        async def trigger_stop() -> None:
            while calls["count"] < 2:
                await asyncio.sleep(0.01)
            stop_event.set()

        stopper = asyncio.create_task(trigger_stop())
        await run_periodic_cleanup(
            stop_event,
            interval_seconds=0.01,
            retention_days=90,
            session_factory=flaky_factory,
        )
        await stopper

    asyncio.run(exercise_periodic_loop())
    assert calls["count"] >= 2


def test_dashboard_routes_static_assets_and_cloud_deploy_files(
    events_env: tuple[TestClient, sessionmaker[Session]],
) -> None:
    """Kiểm tra HTML Dashboard, static CSS/JS và bộ cấu hình Cloud VPS."""
    client, _ = events_env

    root_res = client.get("/")
    assert root_res.status_code == 200
    assert root_res.json()["dashboard_url"] == "/dashboard"

    dash_res = client.get("/dashboard")
    assert dash_res.status_code == 200
    assert "OpenGuard Kids" in dash_res.text
    assert "/dashboard/static/js/matrix_editor.js" in dash_res.text
    assert "/dashboard/static/js/websocket.js" in dash_res.text
    assert "Xóa toàn bộ dữ liệu của con tôi" in dash_res.text
    assert "hidePinResultBox();" in dash_res.text
    assert "wsClient.lockNow(reason, 0, devId);" in dash_res.text
    assert "X-CSRF-Token" in dash_res.text

    domains_res = client.get("/dashboard/domains")
    assert domains_res.status_code == 200
    assert "X-CSRF-Token" in domains_res.text

    reports_res = client.get("/dashboard/reports")
    assert reports_res.status_code == 200
    assert "X-CSRF-Token" in reports_res.text

    login_res = client.get("/dashboard/login")
    assert login_res.status_code == 200
    assert "/api/v1/auth/login" in login_res.text

    redir_res = client.get("/login", follow_redirects=False)
    assert redir_res.status_code == 302
    assert redir_res.headers["location"] == "/dashboard/login"

    css_res = client.get("/dashboard/static/css/style.css")
    assert css_res.status_code == 200
    assert "@media" in css_res.text

    matrix_res = client.get("/dashboard/static/js/matrix_editor.js")
    assert matrix_res.status_code == 200
    assert "ScheduleMatrixEditor" in matrix_res.text

    ws_js_res = client.get("/dashboard/static/js/websocket.js")
    assert ws_js_res.status_code == 200
    assert "wss:" in ws_js_res.text
    assert "gracePeriodSec = 0" in ws_js_res.text
    assert "/api/v1/auth/refresh" in ws_js_res.text
    assert "1008" in ws_js_res.text
    assert "X-CSRF-Token" in ws_js_res.text

    # Xác nhận bộ cấu hình deploy Cloud VPS tồn tại và đúng yêu cầu HTTPS/WS
    nginx_conf = (ROOT_DIR / "deploy/nginx/openguard.conf").read_text(
        encoding="utf-8"
    )
    assert "TLSv1.2 TLSv1.3" in nginx_conf
    assert "proxy_read_timeout 300s" in nginx_conf
    assert "Upgrade $http_upgrade" in nginx_conf

    caddy_conf = (ROOT_DIR / "deploy/caddy/Caddyfile").read_text(
        encoding="utf-8"
    )
    assert "tls1.2 tls1.3" in caddy_conf

    env_example = (ROOT_DIR / ".env.example").read_text(encoding="utf-8")
    assert "OGK_SECRET_KEY" in env_example
    assert "OGK_EVENT_RETENTION_DAYS=90" in env_example
    compose = (ROOT_DIR / "docker-compose.yml").read_text(encoding="utf-8")
    dockerfile = ROOT_DIR / "deploy/docker/Dockerfile"
    assert "dockerfile: deploy/docker/Dockerfile" in compose
    assert "COPY shared /app/shared" in dockerfile.read_text(encoding="utf-8")
    ignore = dockerfile.with_suffix(".dockerignore")
    assert ".env" in ignore.read_text(encoding="utf-8").splitlines()
    assert (ROOT_DIR / "deploy/systemd/openguard-server.service").exists()
