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
from typing import Any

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
from server.app.seeds import seed_data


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


def test_demo_seed_rerun_and_dashboard_data(
    dash_env: tuple[TestClient, sessionmaker[Session]],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    client, factory = dash_env
    monkeypatch.setattr(seed_data, "SessionLocal", factory)
    monkeypatch.setattr(seed_data, "initialize_database", lambda: None)
    now = utc_now()
    monkeypatch.setattr(seed_data, "utc_now", lambda: now)
    seed_data.main()
    credentials = dict(
        line.split()
        for line in capsys.readouterr().out.splitlines()
        if "@" in line
    )
    seed_data.main()
    assert "Existing demo accounts" in capsys.readouterr().out
    # Simulate an account or device name collision in a separate installation.
    with monkeypatch.context() as patch:
        patch.setattr(seed_data, "CHILD_EMAIL", "other@example.com")
        with pytest.raises(ValueError, match="Thiết bị demo"):
            seed_data.main()
        patch.setattr(seed_data, "DEVICE_ID", "other-device")
        with pytest.raises(ValueError, match="Email demo"):
            seed_data.main()
    for email in (seed_data.PARENT_EMAIL, seed_data.CHILD_EMAIL):
        client.cookies.clear()
        login = client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": credentials[email]},
        )
        assert login.status_code == 200
        headers = {"Authorization": "Bearer " + login.json()["access_token"]}

        def get(path: str, headers: dict[str, str] = headers) -> Any:
            response = client.get("/api/v1/" + path, headers=headers)
            assert response.status_code == 200
            return response.json()

        (child,) = get("policy/children")
        cid = child["id"]
        assert get(f"policy/{cid}")["safesearch_enforced"]
        assert get(f"domains/categories?child_id={cid}")["total_rules"] >= 217
        assert get(f"events/children/{cid}")["total_events"] == 49
        report = get(f"reports/children/{cid}?target_date={now.date()}")
        assert all(day["active_seconds"] > 0 for day in report["daily_usage"])
        assert report["total_blocked"] == 14
        assert get(f"requests?child_id={cid}")["total"] == 4
        assert get(f"audit?child_id={cid}")["total"] >= 2
        if email == seed_data.PARENT_EMAIL:
            assert len(get(f"enroll/devices?child_id={cid}")) == 1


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
    assert 'id="nav-role-badge"' not in login_res.text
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

    font_res = client.get(
        "/dashboard/static/fonts/be-vietnam-pro/files/"
        "be-vietnam-pro-vietnamese-400-normal.woff2"
    )
    assert font_res.status_code == 200
    assert "font/woff2" in font_res.headers.get("content-type", "")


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
    footer = tl_res.text.split('<footer class="footer">', 1)[1].split(
        "</footer>", 1
    )[0]
    assert "OpenGuard Kids" in footer
    assert "Tự động xóa nhật ký" not in footer
    assert "Góc của bé" not in footer
    assert "Tổng đài 111" not in footer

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
