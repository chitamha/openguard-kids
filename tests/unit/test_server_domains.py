"""
Bộ kiểm thử đơn vị cho API /api/v1/domains (TV2 - 05/12/2026 - F2, NT2, NT6):
- CRUD danh mục 6 nhóm tên miền chuẩn
- Bảo vệ bất biến Whitelist tối thượng NT6 (7 miền, cấm chặn/sửa/xóa -> 403)
- Kiểm định NT2 (chỉ FQDN thuần hoặc wildcard '*.domain.com' -> 422 nếu sai)
- Nạp seed idempotent (>= 200 domain + 7 NT6) & ghi audit_logs NT5
"""

from __future__ import annotations

import contextlib
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy import event as sa_event
from sqlalchemy.orm import Session, sessionmaker

from server.app.api.v1.auth import login_rate_limiter
from server.app.api.v1.domains import seed_domains_from_file
from server.app.api.v1.enroll import enrollment_pin_store
from server.app.api.v1.ws import manager as ws_manager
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

    assert {"111.vn", "hcmus.edu.vn", "moet.gov.vn"} <= PERMANENT_NT6_WHITELIST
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
    for bad_nt6 in (
        "111.vn", "sub.tongdai111.vn", "*.gov.vn", "unicef.org",
        "hcmus.edu.vn", "lms.hcmus.edu.vn", "*.edu.vn",
    ):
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
    assert s1["nt6_protected_count"] == len(PERMANENT_NT6_WHITELIST)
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


def test_domain_mutations_bump_policy_version_and_dispatch_sync_ws(
    domains_env: tuple[TestClient, sessionmaker[Session], dict[str, str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Thêm/sửa/xóa/seed domain tự tăng Policy.version và đẩy SYNC_POLICY."""
    client, _session_factory, headers = domains_env
    enrollment_pin_store.clear()

    child_res = client.post(
        "/api/v1/policy/children",
        headers=headers,
        json={"name": "Be An", "age": 10},
    )
    assert child_res.status_code == 201
    child_id = child_res.json()["id"]

    pin_res = client.post(
        "/api/v1/enroll/pin",
        headers=headers,
        json={"child_id": child_id, "device_name": "Laptop An"},
    )
    assert pin_res.status_code == 200
    pin_code = pin_res.json()["pin_code"]

    pair_res = client.post(
        "/api/v1/enroll/pair",
        json={
            "pin_code": pin_code,
            "device_fingerprint": "f" * 64,
            "hostname": "LAPTOP-AN",
            "os_version": "Windows 11",
        },
    )
    assert pair_res.status_code == 200
    device_id = pair_res.json()["device_id"]

    dispatched: list[dict[str, Any]] = []

    async def _fake_dispatch(
        *,
        device_id: str,
        action: str,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        entry = {
            "device_id": device_id,
            "action": action,
            "params": params or {},
        }
        dispatched.append(entry)
        return {"device_id": device_id, "delivered": True}

    monkeypatch.setattr(ws_manager, "send_emergency_command", _fake_dispatch)

    def _current_version() -> int:
        res = client.get(f"/api/v1/policy/{child_id}", headers=headers)
        assert res.status_code == 200
        return int(res.json()["policy_version"])

    assert _current_version() == 1

    # 1. POST /domains -> v2 + SYNC_POLICY
    r_create = client.post(
        "/api/v1/domains",
        headers=headers,
        json={
            "domain": "sync-test.example",
            "category": "social_media",
            "is_blocked": True,
        },
    )
    assert r_create.status_code == 201
    rule_id = r_create.json()["id"]
    assert _current_version() == 2
    assert dispatched[-1]["device_id"] == device_id
    assert dispatched[-1]["action"] == "SYNC_POLICY"
    assert dispatched[-1]["params"]["policy_version"] == 2
    assert len(dispatched[-1]["params"]["hmac_signature"]) == 64

    # 2. PUT /domains/{id} -> v3 + SYNC_POLICY
    r_upd = client.put(
        f"/api/v1/domains/{rule_id}",
        headers=headers,
        json={"is_blocked": False},
    )
    assert r_upd.status_code == 200
    assert _current_version() == 3
    assert dispatched[-1]["params"]["policy_version"] == 3

    # 3. DELETE /domains/{id} -> v4 + SYNC_POLICY
    r_del = client.delete(f"/api/v1/domains/{rule_id}", headers=headers)
    assert r_del.status_code == 200
    assert _current_version() == 4
    assert dispatched[-1]["params"]["policy_version"] == 4

    # 4. POST /domains/seed -> v5; gọi lại lần 2 (inserted=0) không tăng thêm
    r_seed1 = client.post("/api/v1/domains/seed", headers=headers)
    assert r_seed1.status_code == 200
    assert r_seed1.json()["inserted"] > 0
    assert _current_version() == 5
    assert dispatched[-1]["params"]["policy_version"] == 5

    # Seed mặc định nhường youtube.com cho SafeSearch (không chặn cứng)
    pol_after_seed = client.get(
        f"/api/v1/policy/{child_id}", headers=headers
    ).json()
    assert "youtube.com" not in pol_after_seed["blocked_domains"]
    assert "tiktok.com" in pol_after_seed["blocked_domains"]

    count_before = len(dispatched)
    r_seed2 = client.post("/api/v1/domains/seed", headers=headers)
    assert r_seed2.status_code == 200
    assert r_seed2.json()["inserted"] == 0
    assert _current_version() == 5
    assert len(dispatched) == count_before

    # Xác minh trang Dashboard /dashboard/domains dùng đúng mã emergency_nt6
    html_res = client.get("/dashboard/domains")
    assert html_res.status_code == 200
    assert "emergency_nt6" in html_res.text
    assert "emergency_whitelist" not in html_res.text
    enrollment_pin_store.clear()


def test_domain_per_child_access_modes_migration_and_age_defaults(
    domains_env: tuple[TestClient, sessionmaker[Session], dict[str, str]],
    tmp_path: Path,
) -> None:
    """Phủ nhánh access_mode, cô lập theo trẻ/nhà, độ tuổi 6-11 & migration."""
    import sqlite3 as _sqlite3

    from server.app.core.domain_seed import default_policy_limits_for_age
    from server.app.db.session import ensure_domain_rules_migration
    from server.app.models.child import Child
    from server.app.models.domain_rule import DomainRule
    from server.app.schemas.domain import resolve_access_mode_and_flags

    client, SessionLocalTest, h1 = domains_env

    assert default_policy_limits_for_age(8) == (60, 90)
    assert default_policy_limits_for_age(14) == (120, 180)
    assert resolve_access_mode_and_flags(
        access_mode="whitelist", is_blocked=False, is_whitelist=False
    ) == ("whitelist", False, True)
    assert resolve_access_mode_and_flags(
        access_mode="block", is_blocked=False, is_whitelist=False
    ) == ("block", True, False)
    assert resolve_access_mode_and_flags(
        access_mode=None, is_blocked=False, is_whitelist=True
    ) == ("whitelist", False, True)
    assert resolve_access_mode_and_flags(
        access_mode=None, is_blocked=False, is_whitelist=False
    ) == ("allow", False, False)
    with pytest.raises(ValueError, match="CONFLICTING_DOMAIN_FLAGS"):
        resolve_access_mode_and_flags(
            access_mode=None, is_blocked=True, is_whitelist=True
        )

    # Tạo 2 con (9 tuổi và 14 tuổi) + phụ huynh khác để test IDOR & xung đột
    c_kid = int(
        client.post(
            "/api/v1/policy/children",
            json={"name": "Be Nho", "age": 9},
            headers=h1,
        ).json()["id"]
    )
    c_teen = int(
        client.post(
            "/api/v1/policy/children",
            json={"name": "Anh Lon", "age": 14},
            headers=h1,
        ).json()["id"]
    )

    assert (
        client.post(
            "/api/v1/auth/register",
            json={
                "email": "other_dom@ogk.vn",
                "password": "StrongPassword123!",
                "full_name": "Other Parent",
            },
        ).status_code
        == 201
    )
    t2 = client.post(
        "/api/v1/auth/login",
        json={
            "email": "other_dom@ogk.vn",
            "password": "StrongPassword123!",
        },
    ).json()["access_token"]
    client.cookies.clear()
    h2 = {"Authorization": f"Bearer {t2}"}

    # Query child_id lệch body child_id -> 422
    assert (
        client.post(
            f"/api/v1/domains?child_id={c_kid}",
            json={
                "child_id": c_teen,
                "domain": "x.example",
                "category": "education",
            },
            headers=h1,
        ).status_code
        == 422
    )
    # access_mode mâu thuẫn flag -> 422
    assert (
        client.post(
            "/api/v1/domains",
            json={
                "child_id": c_kid,
                "domain": "m1.example",
                "category": "education",
                "access_mode": "whitelist",
                "is_blocked": True,
            },
            headers=h1,
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/v1/domains",
            json={
                "child_id": c_kid,
                "domain": "m2.example",
                "category": "education",
                "access_mode": "block",
                "is_whitelist": True,
            },
            headers=h1,
        ).status_code
        == 422
    )

    r_q = client.post(
        "/api/v1/domains",
        json={
            "child_id": c_teen,
            "domain": "quota-site.example",
            "category": "online_games",
            "access_mode": "quota_limited",
        },
        headers=h1,
    )
    assert r_q.status_code == 201
    rid_q = r_q.json()["id"]
    assert r_q.json()["access_mode"] == "quota_limited"

    r_s = client.post(
        "/api/v1/domains",
        json={
            "child_id": c_teen,
            "domain": "sched-site.example",
            "category": "kids_entertainment",
            "access_mode": "schedule_limited",
        },
        headers=h1,
    )
    assert r_s.status_code == 201

    # Lọc theo access_mode + cập nhật giữ nguyên mode + xung đột flag/domain
    filtered = client.get(
        f"/api/v1/domains?child_id={c_teen}&access_mode=quota_limited",
        headers=h1,
    )
    assert filtered.status_code == 200 and len(filtered.json()) == 1

    assert (
        client.put(
            f"/api/v1/domains/{rid_q}",
            json={"notes": "Keep quota_limited"},
            headers=h1,
        ).json()["access_mode"]
        == "quota_limited"
    )
    assert (
        client.put(
            f"/api/v1/domains/{rid_q}",
            json={"access_mode": "block", "is_blocked": False},
            headers=h1,
        ).status_code
        == 422
    )
    assert (
        client.put(
            f"/api/v1/domains/{rid_q}",
            json={"access_mode": "whitelist", "is_whitelist": False},
            headers=h1,
        ).status_code
        == 422
    )
    assert (
        client.put(
            f"/api/v1/domains/{rid_q}",
            json={"domain": "sched-site.example"},
            headers=h1,
        ).status_code
        == 409
    )
    # parent_id=None trên rule gắn child_id vẫn phải bị chặn IDOR (403)
    assert client.get(f"/api/v1/domains/{rid_q}", headers=h2).status_code == (
        403
    )

    with SessionLocalTest() as db:
        r_null_p = db.query(DomainRule).filter(DomainRule.id == rid_q).first()
        assert r_null_p is not None
        r_null_p.parent_id = None
        db.commit()
    assert client.get(f"/api/v1/domains/{rid_q}", headers=h2).status_code == (
        403
    )

    # Xóa child_id của rule (global fallback của parent) & test rename conflict
    r_g1 = client.post(
        "/api/v1/domains",
        json={
            "child_id": c_kid,
            "domain": "global1.example",
            "category": "education",
            "access_mode": "allow",
        },
        headers=h1,
    ).json()
    r_g2 = client.post(
        "/api/v1/domains",
        json={
            "child_id": c_kid,
            "domain": "global2.example",
            "category": "education",
            "access_mode": "allow",
        },
        headers=h1,
    ).json()
    with SessionLocalTest() as db:
        for gid in (r_g1["id"], r_g2["id"]):
            row = db.query(DomainRule).filter(DomainRule.id == gid).first()
            assert row is not None
            row.child_id = None
        db.commit()
    assert (
        client.put(
            f"/api/v1/domains/{r_g1['id']}",
            json={"domain": "global2.example", "access_mode": "block"},
            headers=h1,
        ).status_code
        == 409
    )

    # Seed riêng độ tuổi 6-11 vs 12+ và test seed_domains_from_file trực tiếp
    custom_seed = tmp_path / "mini_seed.json"
    custom_seed.write_text(
        json.dumps(
            {
                "permanent_whitelist": [{"domain": "111.vn"}],
                "test_domains": [
                    {
                        "domain": "u1.example",
                        "category": "uncategorized",
                        "action": "ALLOW",
                    },
                    {
                        "domain": "u2.example",
                        "category": "uncategorized",
                        "action": "BLOCK_BY_DEFAULT",
                    },
                    {
                        "domain": "ed.example",
                        "category": "education",
                        "action": "ALLOW",
                    },
                    {
                        "domain": "sub.111.vn",
                        "category": "education",
                        "action": "BLOCK_BY_DEFAULT",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    with SessionLocalTest() as db:
        ins_null, skip_null = seed_domains_from_file(db, custom_seed)
        assert (ins_null, skip_null) == (5, 0)
        db.commit()
        ins_kid, _ = seed_domains_from_file(
            db, custom_seed, child_id=c_kid, child_age=9
        )
        assert ins_kid == 5
        db.commit()
        kid_u1 = (
            db.query(DomainRule)
            .filter(
                DomainRule.child_id == c_kid, DomainRule.domain == "u1.example"
            )
            .first()
        )
        assert kid_u1 is not None and kid_u1.is_blocked is True

    # Test ensure_domain_rules_migration trên SQLite bảng cũ & bảng đã nâng cấp
    mig_db_path = tmp_path / "legacy_domains.db"
    with (
        contextlib.closing(_sqlite3.connect(mig_db_path)) as raw_conn,
        raw_conn,
    ):
        raw_conn.execute(
            "CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT)"
        )
        raw_conn.execute(
            "CREATE TABLE children (id INTEGER PRIMARY KEY AUTOINCREMENT)"
        )
        raw_conn.execute(
            "CREATE TABLE domain_rules ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "domain VARCHAR(255) NOT NULL UNIQUE,"
            "category VARCHAR(50) NOT NULL,"
            "is_blocked BOOLEAN NOT NULL DEFAULT 1,"
            "is_whitelist BOOLEAN NOT NULL DEFAULT 0,"
            "notes VARCHAR(255) NOT NULL DEFAULT '',"
            "created_at DATETIME NOT NULL"
            ")"
        )
        raw_conn.execute(
            "INSERT INTO domain_rules (domain, category, is_blocked, "
            "is_whitelist, notes, created_at) VALUES "
            "('dns.google', 'doh_bypass', 1, 0, 'doh', '2026-12-01T00:00:00'),"
            "('111.vn', 'emergency_nt6', 0, 1, 'nt6', '2026-12-01T00:00:00'),"
            "('ok.example', 'education', 0, 0, 'ok', '2026-12-01T00:00:00')"
        )
        raw_conn.commit()
    mig_engine = create_engine(f"sqlite:///{mig_db_path}")
    ensure_domain_rules_migration(mig_engine)
    # Chạy lần 2 -> không đụng bảng đã nâng cấp (trả về ngay)
    ensure_domain_rules_migration(mig_engine)
    # Kiểm tra nhánh fallback autoindex cũ khi chỉ thiếu bỏ UNIQUE(domain)
    legacy_u_path = tmp_path / "legacy_unique_cols.db"
    with (
        contextlib.closing(_sqlite3.connect(legacy_u_path)) as raw_conn2,
        raw_conn2,
    ):
        raw_conn2.execute(
            "CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT)"
        )
        raw_conn2.execute(
            "CREATE TABLE children (id INTEGER PRIMARY KEY AUTOINCREMENT)"
        )
        raw_conn2.execute(
            "CREATE TABLE domain_rules ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "parent_id INTEGER, child_id INTEGER,"
            "domain VARCHAR(255) NOT NULL UNIQUE,"
            "category VARCHAR(50) NOT NULL,"
            "access_mode VARCHAR(24) NOT NULL DEFAULT 'block',"
            "is_blocked BOOLEAN NOT NULL DEFAULT 1,"
            "is_whitelist BOOLEAN NOT NULL DEFAULT 0,"
            "notes VARCHAR(255) NOT NULL DEFAULT '',"
            "created_at DATETIME NOT NULL)"
        )
        raw_conn2.commit()
    mig_engine2 = create_engine(f"sqlite:///{legacy_u_path}")
    ensure_domain_rules_migration(mig_engine2)
    # Bảng không tồn tại -> no-op
    empty_engine = create_engine(f"sqlite:///{tmp_path / 'empty_mig.db'}")
    ensure_domain_rules_migration(empty_engine)
    for e in (mig_engine, mig_engine2, empty_engine):
        e.dispose()
    _ = Child  # satisfy flake8 if needed
    enrollment_pin_store.clear()
