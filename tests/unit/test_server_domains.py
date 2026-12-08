"""
Bộ kiểm thử đơn vị cho API /api/v1/domains (TV2 - 05/12/2026 - F2, NT2, NT6):
- CRUD danh mục 6 nhóm tên miền chuẩn
- Bảo vệ bất biến Whitelist tối thượng NT6 (7 miền, cấm chặn/sửa/xóa -> 403)
- Kiểm định NT2 (chỉ FQDN thuần hoặc wildcard '*.domain.com' -> 422 nếu sai)
- Nạp seed idempotent (>= 200 domain + 7 NT6) & ghi audit_logs NT5
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy import event as sa_event
from sqlalchemy.orm import Session, sessionmaker

from server.app.api.v1.auth import login_rate_limiter
from server.app.api.v1.domains import seed_domains_from_file
from server.app.db.base import Base
from server.app.db.session import get_db, set_sqlite_pragma
from server.app.main import app
from server.app.models.audit_log import AuditLog
from server.app.schemas.domain import (
    DOMAIN_CATEGORIES,
    EMERGENCY_CATEGORY,
    PERMANENT_NT6_WHITELIST,
    is_protected_nt6_domain,
    normalize_domain_pattern,
)


@pytest.fixture
def domains_env(
    tmp_path: Path,
) -> Iterator[tuple[TestClient, sessionmaker[Session], dict[str, str]]]:
    """Tạo SQLite WAL cô lập và tài khoản phụ huynh đã đăng nhập."""
    db_file = tmp_path / "domains_test.db"
    engine = create_engine(
        f"sqlite:///{db_file}", connect_args={"check_same_thread": False}
    )
    sa_event.listen(engine, "connect", set_sqlite_pragma)
    Base.metadata.create_all(bind=engine)
    SessionLocalTest = sessionmaker(
        autocommit=False, autoflush=False, bind=engine
    )

    def _override_db() -> Iterator[Session]:
        with SessionLocalTest() as db:
            yield db

    app.dependency_overrides[get_db] = _override_db
    login_rate_limiter.clear()
    try:
        with TestClient(app, base_url="https://testserver") as client:
            reg = client.post(
                "/api/v1/auth/register",
                json={
                    "email": "dom_parent@ogk.vn",
                    "password": "StrongPassword123!",
                    "full_name": "Parent Domains",
                },
            )
            assert reg.status_code == 201
            login = client.post(
                "/api/v1/auth/login",
                json={
                    "email": "dom_parent@ogk.vn",
                    "password": "StrongPassword123!",
                },
            )
            assert login.status_code == 200
            token = login.json()["access_token"]
            client.cookies.clear()
            headers = {
                "Authorization": f"Bearer {token}",
                "X-Forwarded-For": "198.51.100.77",
            }
            yield client, SessionLocalTest, headers
    finally:
        login_rate_limiter.clear()
        app.dependency_overrides.pop(get_db, None)
        engine.dispose()


def test_domain_schema_normalization_and_nt6_matching() -> None:
    """Kiểm tra chuẩn hóa FQDN/wildcard NT2 và nhận diện 7 miền NT6."""
    assert normalize_domain_pattern("  Example.COM. ") == "example.com"
    assert normalize_domain_pattern("*.Social.NET.") == "*.social.net"
    for bad in (
        "   ",
        "https://tiktok.com",
        "tiktok.com/video/1",
        "google.com?q=test",
        "my title here",
        "*.bad",
        "localhost",
        "foo.-bar.com",
        "foo.bar-.com",
    ):
        with pytest.raises(ValueError, match="INVALID_DOMAIN"):
            normalize_domain_pattern(bad)

    assert len(PERMANENT_NT6_WHITELIST) == 7
    assert is_protected_nt6_domain("111.vn") is True
    assert is_protected_nt6_domain("help.111.vn") is True
    assert is_protected_nt6_domain("*.tongdai111.vn") is True
    assert is_protected_nt6_domain("*.gov.vn") is True  # bao trùm bocongan
    assert is_protected_nt6_domain("tiktok.com") is False


def test_domains_crud_filters_nt6_protection_and_seed(
    domains_env: tuple[TestClient, sessionmaker[Session], dict[str, str]],
    tmp_path: Path,
) -> None:
    """Kiểm tra toàn bộ CRUD 6 nhóm, bảo vệ NT6 (403), seed >= 200 & audit."""
    client, session_factory, headers = domains_env

    # Chưa xác thực -> 401
    assert client.get("/api/v1/domains").status_code == 401

    # 1. GET /categories (6 nhóm chuẩn + emergency_nt6 + 7 miền NT6)
    cat_res = client.get("/api/v1/domains/categories", headers=headers)
    assert cat_res.status_code == 200
    cat_body = cat_res.json()
    cat_names = [c["category"] for c in cat_body["categories"]]
    assert cat_names == [*DOMAIN_CATEGORIES, EMERGENCY_CATEGORY]
    assert set(cat_body["permanent_nt6_whitelist"]) == PERMANENT_NT6_WHITELIST
    assert cat_body["total_rules"] == 0

    # 2. Cấm chặn / tắt whitelist 7 miền NT6, subdomain và wildcard bao trùm
    for bad_nt6 in ("111.vn", "sub.tongdai111.vn", "*.gov.vn", "unicef.org"):
        r_block = client.post(
            "/api/v1/domains",
            headers=headers,
            json={
                "domain": bad_nt6,
                "category": "harmful_content",
                "is_blocked": True,
                "is_whitelist": False,
            },
        )
        assert r_block.status_code == 403
        assert r_block.json()["detail"]["error_code"] == (
            "NT6_WHITELIST_PROTECTED"
        )

    # Cho phép đăng ký NT6 dưới dạng whitelist bất biến
    r_nt6_ok = client.post(
        "/api/v1/domains",
        headers=headers,
        json={
            "domain": "111.vn",
            "category": EMERGENCY_CATEGORY,
            "is_blocked": False,
            "is_whitelist": True,
            "notes": "  Tong dai 111  ",
        },
    )
    assert r_nt6_ok.status_code == 201
    nt6_id = r_nt6_ok.json()["id"]
    assert r_nt6_ok.json()["is_nt6_protected"] is True
    assert r_nt6_ok.json()["notes"] == "Tong dai 111"

    # Cấm đổi tên, cấm chặn/gỡ whitelist, cấm xóa rule NT6
    assert (
        client.put(
            f"/api/v1/domains/{nt6_id}",
            headers=headers,
            json={"domain": "other.example"},
        ).status_code
        == 403
    )
    assert (
        client.put(
            f"/api/v1/domains/{nt6_id}",
            headers=headers,
            json={"is_blocked": True, "is_whitelist": False},
        ).status_code
        == 403
    )
    assert (
        client.delete(f"/api/v1/domains/{nt6_id}", headers=headers).status_code
        == 403
    )
    # Cho phép cập nhật ghi chú NT6 nếu vẫn giữ is_whitelist=True
    r_nt6_note = client.put(
        f"/api/v1/domains/{nt6_id}",
        headers=headers,
        json={"notes": "Duong day nong 111"},
    )
    assert r_nt6_note.status_code == 200
    assert r_nt6_note.json()["notes"] == "Duong day nong 111"

    # 3. Validation NT2, category, conflicting flags & duplicate 409
    assert (
        client.post(
            "/api/v1/domains",
            headers=headers,
            json={
                "domain": "bad.example",
                "category": "unknown_group",
                "is_blocked": True,
            },
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/v1/domains",
            headers=headers,
            json={
                "domain": "https://tiktok.com/abc",
                "category": "social_media",
                "is_blocked": True,
            },
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/v1/domains",
            headers=headers,
            json={
                "domain": "conflict.example",
                "category": "social_media",
                "is_blocked": True,
                "is_whitelist": True,
            },
        ).status_code
        == 422
    )

    # 4. Create / Get / List / Update / Delete bình thường
    r_c1 = client.post(
        "/api/v1/domains",
        headers=headers,
        json={
            "domain": "*.ads-sim.example",
            "category": "harmful_content",
            "is_blocked": True,
            "notes": "Chan quang cao",
        },
    )
    assert r_c1.status_code == 201
    c1_id = r_c1.json()["id"]

    # Trùng domain -> 409
    assert (
        client.post(
            "/api/v1/domains",
            headers=headers,
            json={
                "domain": "*.ads-sim.example",
                "category": "harmful_content",
            },
        ).status_code
        == 409
    )

    r_c2 = client.post(
        "/api/v1/domains",
        headers=headers,
        json={
            "domain": "study.example",
            "category": "education",
            "is_blocked": False,
            "is_whitelist": True,
        },
    )
    assert r_c2.status_code == 201
    c2_id = r_c2.json()["id"]

    assert (
        client.get(f"/api/v1/domains/{c1_id}", headers=headers).status_code
        == 200
    )
    assert (
        client.get("/api/v1/domains/99999", headers=headers).status_code == 404
    )

    listed = client.get(
        "/api/v1/domains?category=harmful_content&is_blocked=true"
        "&is_whitelist=false&search=ads-sim",
        headers=headers,
    )
    assert listed.status_code == 200
    assert [x["domain"] for x in listed.json()] == ["*.ads-sim.example"]

    # Update lỗi validation, trùng tên (409) & cập nhật thành công
    assert (
        client.put(
            f"/api/v1/domains/{c1_id}",
            headers=headers,
            json={"category": "bad_cat"},
        ).status_code
        == 422
    )
    assert (
        client.put(
            f"/api/v1/domains/{c1_id}",
            headers=headers,
            json={"domain": "study.example"},
        ).status_code
        == 409
    )
    r_upd_noop = client.put(
        f"/api/v1/domains/{c1_id}",
        headers=headers,
        json={"domain": None, "category": None, "notes": None},
    )
    assert r_upd_noop.status_code == 200
    r_upd = client.put(
        f"/api/v1/domains/{c1_id}",
        headers=headers,
        json={"domain": "ads-new.example", "category": "social_media"},
    )
    assert r_upd.status_code == 200
    assert r_upd.json()["domain"] == "ads-new.example"

    r_del = client.delete(f"/api/v1/domains/{c2_id}", headers=headers)
    assert r_del.status_code == 200
    assert r_del.json()["domain"] == "study.example"

    # 5. Seed idempotent >= 200 tên miền đủ 6 nhóm + 7 NT6
    seed1 = client.post("/api/v1/domains/seed", headers=headers)
    assert seed1.status_code == 200
    s1 = seed1.json()
    assert s1["inserted"] >= 200
    assert s1["skipped"] == 1  # 111.vn đã tạo sẵn ở bước 2
    assert s1["nt6_protected_count"] == 7
    assert s1["total_rules"] >= 217

    seed2 = client.post("/api/v1/domains/seed", headers=headers)
    assert seed2.status_code == 200
    assert seed2.json()["inserted"] == 0
    assert seed2.json()["skipped"] == 217

    with session_factory() as db:
        with pytest.raises(FileNotFoundError):
            seed_domains_from_file(db, tmp_path / "missing.json")
        logs = db.query(AuditLog).order_by(AuditLog.id.asc()).all()
        actions = {entry.action for entry in logs}
        assert {
            "CREATE_DOMAIN_RULE",
            "UPDATE_DOMAIN_RULE",
            "DELETE_DOMAIN_RULE",
            "SEED_DOMAIN_RULES",
        } <= actions
        assert any(entry.ip_address == "198.51.100.77" for entry in logs)
