"""
Kiểm thử Giao diện Web Dashboard còn lại [Bước 2c]:
- 7 trang Web Dashboard (/login, /dashboard, /reports, /domains,
  /requests, /audit, /child-view & /child_view)
- Tài nguyên tĩnh (common.js, websocket.js, style.css)
- Đồng bộ thanh điều hướng 6 mục & phân quyền child-view / parent (NT1, NT3)
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy import event as sa_event
from sqlalchemy.orm import Session, sessionmaker

from server.app.api.v1.auth import login_rate_limiter
from server.app.db.base import Base, utc_now
from server.app.db.session import get_db, set_sqlite_pragma
from server.app.main import app
from server.app.models.device import Device
from server.app.models.event import Event
from server.app.models.user import User


@pytest.fixture
def dash_env(
    tmp_path: Path,
) -> Iterator[tuple[TestClient, sessionmaker[Session]]]:
    """Khởi tạo SQLite WAL cô lập cho kiểm thử các trang Dashboard Bước 2c."""
    db_file = tmp_path / "dashboard_step2c.db"
    engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False},
    )
    sa_event.listen(engine, "connect", set_sqlite_pragma)
    Base.metadata.create_all(bind=engine)
    session_factory = sessionmaker(
        autocommit=False, autoflush=False, bind=engine
    )

    def _override_db() -> Iterator[Session]:
        with session_factory() as db:
            yield db

    app.dependency_overrides[get_db] = _override_db
    login_rate_limiter.clear()
    try:
        with TestClient(app, base_url="https://testserver") as client:
            yield client, session_factory
    finally:
        login_rate_limiter.clear()
        app.dependency_overrides.pop(get_db, None)
        engine.dispose()


def _create_user_token(
    client: TestClient,
    session_factory: sessionmaker[Session],
    prefix: str,
    *,
    role: str = "parent",
    linked_child_id: int | None = None,
) -> str:
    email = f"{prefix}_{uuid.uuid4().hex[:8]}@ogk.vn"
    password = "StrongPassword#2026"
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": password,
            "full_name": f"User {prefix}",
        },
        headers={"X-Forwarded-For": "203.0.113.10"},
    )
    assert reg.status_code == 201
    if role != "parent" or linked_child_id is not None:
        with session_factory() as db:
            user = db.query(User).filter(User.email == email).first()
            assert user is not None
            user.role = role
            user.linked_child_id = linked_child_id
            db.commit()
    login = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
        headers={"X-Forwarded-For": "203.0.113.11"},
    )
    assert login.status_code == 200
    client.cookies.clear()
    return str(login.json()["access_token"])


def test_all_seven_dashboard_pages_routes_and_navigation(
    dash_env: tuple[TestClient, sessionmaker[Session]],
) -> None:
    """Xác minh đủ 7 trang Web Dashboard, static JS/CSS và thanh điều hướng."""
    client, _ = dash_env

    login = client.get("/dashboard/login")
    assert login.status_code == 200
    block = client.get("/dashboard/block")
    for element in (
        "mobile-menu-toggle",
        "mobile-drawer",
        "mobile-logout-btn",
    ):
        assert f'id="{element}"' not in login.text
        assert f'id="{element}"' in block.text

    nav_routes = (
        "/dashboard",
        "/dashboard/reports",
        "/dashboard/domains",
        "/dashboard/requests",
        "/dashboard/audit",
        "/dashboard/child-view",
    )
    for route in nav_routes:
        res = client.get(route)
        assert res.status_code == 200
        for expected_link in nav_routes:
            assert expected_link in res.text

    # Hỗ trợ cả bí danh /dashboard/child_view và /dashboard/login
    alias_res = client.get("/dashboard/child_view")
    assert alias_res.status_code == 200
    assert "Hôm nay em đã dùng gì" in alias_res.text

    login_res = client.get("/dashboard/login")
    assert login_res.status_code == 200
    assert "/dashboard/child-view" in login_res.text

    # Kiểm tra chi tiết nội dung từng trang Bước 2c
    req_html = client.get("/dashboard/requests").text
    assert "requests-list" in req_html
    assert "/api/v1/requests" in req_html
    assert "onChildRequestCreated" in req_html
    assert "/dashboard/static/js/common.js" in req_html

    audit_html = client.get("/dashboard/audit").text
    assert "tbody-audit-logs" in audit_html
    assert "/api/v1/audit" in audit_html
    assert "NT5" in audit_html

    cv_html = client.get("/dashboard/child-view").text
    assert "Hôm nay em đã dùng gì" in cv_html
    assert "Ứng dụng này ghi nhận gì về em" in cv_html
    assert "Xin thêm giờ" in cv_html
    assert "Báo chặn nhầm" in cv_html
    assert "20-20-20" in cv_html
    assert "/api/v1/reports/children/" in cv_html
    assert "/api/v1/audit" in cv_html
    assert "/api/v1/requests" in cv_html

    # Kiểm tra static JS/CSS mới
    common_js = client.get("/dashboard/static/js/common.js")
    assert common_js.status_code == 200
    assert "OGKCommon" in common_js.text
    assert "X-CSRF-Token" in common_js.text
    assert "applyRoleNavigation" in common_js.text

    ws_js = client.get("/dashboard/static/js/websocket.js")
    assert ws_js.status_code == 200
    assert "CHILD_REQUEST_CREATED" in ws_js.text
    assert "CHILD_REQUEST_RESPONSE" in ws_js.text

    css_res = client.get("/dashboard/static/css/style.css")
    assert css_res.status_code == 200
    assert ".request-card" in css_res.text
    assert ".child-hero-card" in css_res.text
    assert ".audit-json-pre" in css_res.text


def test_step2c_child_view_requests_and_audit_flow(
    dash_env: tuple[TestClient, sessionmaker[Session]],
) -> None:
    """Kiểm thử luồng dữ liệu API phục vụ child_view, requests và audit."""
    client, session_factory = dash_env
    parent_tok = _create_user_token(client, session_factory, "p2c")
    p_hdrs = {
        "Authorization": f"Bearer {parent_tok}",
        "X-Forwarded-For": "203.0.113.20",
    }

    child_res = client.post(
        "/api/v1/policy/children",
        json={"name": "Bé Minh", "age": 9, "auto_seed_domains": False},
        headers=p_hdrs,
    )
    assert child_res.status_code == 201
    child_id = int(child_res.json()["id"])

    child_tok = _create_user_token(
        client,
        session_factory,
        "cv2c",
        role="child-view",
        linked_child_id=child_id,
    )
    cv_hdrs = {
        "Authorization": f"Bearer {child_tok}",
        "X-Forwarded-For": "203.0.113.21",
    }

    with session_factory() as db:
        db.add(
            Device(
                device_id="dev_seed_mock",
                child_id=child_id,
                fingerprint_hash="a" * 64,
                hostname="MINH-LAPTOP",
                os_version="Windows 11",
                is_active=True,
            )
        )
        db.flush()
        db.add(
            Event(
                device_id="dev_seed_mock",
                child_id=child_id,
                event_type="app_usage",
                subject="scratch.exe",
                duration_sec=1200,
                timestamp=utc_now(),
            )
        )
        db.commit()

    # child-view gửi yêu cầu xin thêm giờ (NT3)
    req_create = client.post(
        "/api/v1/requests",
        json={
            "child_id": child_id,
            "request_type": "more_time",
            "requested_minutes": 15,
            "reason": "Em làm nốt bài Toán",
        },
        headers=cv_hdrs,
    )
    assert req_create.status_code == 201
    req_id = int(req_create.json()["id"])

    # Phụ huynh xem danh sách & phê duyệt yêu cầu
    list_pending = client.get(
        f"/api/v1/requests?child_id={child_id}&status=pending",
        headers=p_hdrs,
    )
    assert list_pending.status_code == 200
    assert list_pending.json()["total"] == 1

    resolve_res = client.post(
        f"/api/v1/requests/{req_id}/resolve",
        json={
            "decision": "approved",
            "granted_minutes": 20,
            "parent_response": "Mẹ đồng ý nhé",
        },
        headers=p_hdrs,
    )
    assert resolve_res.status_code == 200
    assert resolve_res.json()["granted_minutes"] == 20

    # child-view xem cùng số liệu báo cáo, yêu cầu đã duyệt và Audit Log (NT5)
    cv_rep = client.get(
        f"/api/v1/reports/children/{child_id}?period=day",
        headers=cv_hdrs,
    )
    assert cv_rep.status_code == 200
    assert cv_rep.json()["child_name"] == "Bé Minh"

    cv_reqs = client.get(
        f"/api/v1/requests?child_id={child_id}",
        headers=cv_hdrs,
    )
    assert cv_reqs.status_code == 200
    assert cv_reqs.json()["items"][0]["status"] == "approved"
    assert cv_reqs.json()["items"][0]["parent_response"] == "Mẹ đồng ý nhé"

    cv_audit = client.get(
        f"/api/v1/audit?child_id={child_id}",
        headers=cv_hdrs,
    )
    assert cv_audit.status_code == 200
    actions = {item["action"] for item in cv_audit.json()["items"]}
    assert "RESOLVE_CHILD_REQUEST_APPROVED" in actions
    assert "CREATE_CHILD_REQUEST" in actions


def test_upgraded_ui_routes_timeline_block_and_design_tokens(
    dash_env: tuple[TestClient, sessionmaker[Session]],
) -> None:
    """Xác minh 2 trang mới (/timeline, /block), design tokens & NT2/NT6."""
    client, _ = dash_env

    tl_res = client.get("/dashboard/timeline")
    assert tl_res.status_code == 200
    assert "Dòng thời gian" in tl_res.text
    assert "Trạng thái sử dụng" in tl_res.text
    assert "Truy vấn tên miền (DNS)" in tl_res.text
    assert "Tổng đài 111" in tl_res.text

    blk_res = client.get("/dashboard/block")
    assert blk_res.status_code == 200
    assert "OPENGUARD KIDS" in blk_res.text
    assert "Xin thêm giờ" in blk_res.text
    assert "Báo chặn nhầm" in blk_res.text
    assert "Cổng trường học" in blk_res.text
    assert "Tổng đài 111" in blk_res.text

    dash_res = client.get("/dashboard")
    assert dash_res.status_code == 200
    assert "Top 10 Tên miền" in dash_res.text
    assert "Top Window Titles" not in dash_res.text
    assert "Phân bổ theo 6 nhóm" in dash_res.text
    assert "Hôm nay em đã dùng gì" in dash_res.text
    assert "Ứng dụng này ghi nhận gì về em" in dash_res.text

    css_res = client.get("/dashboard/static/css/style.css")
    assert css_res.status_code == 200
    assert "--primary: #6D4AFF" in css_res.text
    assert "--secondary: #3B82F6" in css_res.text
    assert "--bg-page: #F8FAFC" in css_res.text
    assert "--bg-tint: #F5F3FF" in css_res.text
    assert ".mobile-bottom-nav" in css_res.text
    assert ".block-card" in css_res.text

    matrix_js = client.get("/dashboard/static/js/matrix_editor.js")
    assert matrix_js.status_code == 200
    assert "matrix-mobile-view" in matrix_js.text
