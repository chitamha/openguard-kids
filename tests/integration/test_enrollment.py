"""
Integration Test 1 — Luồng Ghép đôi Thiết bị (Enrollment Flow):
- Đăng ký phụ huynh (F5 >= 10 ký tự), tạo hồ sơ trẻ & chính sách mặc định 6-11.
- Sinh mã PIN 8 số, ghép đôi qua EnrollClient thật với AgentConfigManager.
- Xác thực từ chối replay PIN dùng 2 lần, từ chối sai device_fingerprint (403),
  xoay vòng refresh token và hủy ghép đôi thu hồi JWT (401).
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy import event as sa_event
from sqlalchemy.orm import Session, sessionmaker

from agent.comm.enroll_client import EnrollClient, EnrollmentError
from agent.core.config import AgentConfigManager
from server.app.api.v1.auth import login_rate_limiter
from server.app.db.base import Base
from server.app.db.session import get_db, set_sqlite_pragma
from server.app.main import app


def _make_local_client(
    tmp_path: Path, name: str
) -> tuple[TestClient, sessionmaker[Session], Any]:
    db_file = tmp_path / f"{name}.db"
    engine = create_engine(
        f"sqlite:///{db_file}", connect_args={"check_same_thread": False}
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
    client = TestClient(app, base_url="https://testserver")
    return client, session_factory, engine


def test_integration_pin_enrollment_refresh_and_unpair_lifecycle(
    tmp_path: Path,
) -> None:
    """Kiểm thử end-to-end ghép đôi PIN 8 số, fingerprint, refresh & unpair."""
    client, _sf, engine = _make_local_client(tmp_path, "enroll_it")
    try:
        with client:
            reg = client.post(
                "/api/v1/auth/register",
                json={
                    "email": "it_enroll@ogk.vn",
                    "password": "StrongPassword123!",
                    "full_name": "Phu Huynh Enroll",
                },
            )
            assert reg.status_code == 201
            token = client.post(
                "/api/v1/auth/login",
                json={
                    "email": "it_enroll@ogk.vn",
                    "password": "StrongPassword123!",
                },
            ).json()["access_token"]
            client.cookies.clear()
            p_headers = {"Authorization": f"Bearer {token}"}

            child_res = client.post(
                "/api/v1/policy/children",
                json={
                    "name": "Be An",
                    "age": 8,
                    "auto_seed_domains": True,
                },
                headers=p_headers,
            )
            assert child_res.status_code == 201
            child_id = int(child_res.json()["id"])

            pol_res = client.get(
                f"/api/v1/policy/{child_id}", headers=p_headers
            )
            assert pol_res.status_code == 200
            pol_json = pol_res.json()
            assert pol_json["daily_limit_minutes"] == 60
            assert pol_json["weekend_limit_minutes"] == 90
            assert "uncategorized-01.example" in pol_json["blocked_domains"]

            pin_code = client.post(
                "/api/v1/enroll/pin",
                json={"child_id": child_id, "device_name": "PC-Phong-Hoc"},
                headers=p_headers,
            ).json()["pin_code"]
            assert len(pin_code) == 8 and pin_code.isdigit()

            fp = "a" * 64
            cfg_mgr = AgentConfigManager(
                tmp_path / "agent" / "config.json",
                protect_fn=lambda value: value,
                unprotect_fn=lambda value: value,
                env={"OGK_SERVER_URL": "https://testserver"},
            )
            enroll_client = EnrollClient(
                cfg_mgr,
                http_post=lambda url, json=None, **_kw: client.post(
                    url.replace("https://testserver", ""), json=json
                ),
                fingerprint_fn=lambda: fp,
                hostname_fn=lambda: "PC-PHONG-HOC",
                os_version_fn=lambda: "Windows 11",
            )
            enrolled = enroll_client.pair(pin_code)
            assert enrolled.child_id == child_id
            assert enrolled.hmac_secret

            # Replay PIN lần 2 phải thất bại (single-use)
            with pytest.raises(EnrollmentError):
                enroll_client.pair(pin_code)

            # Kiểm tra /policy/current đúng fingerprint cho phép, sai -> 403
            dev_hdrs = {"Authorization": f"Bearer {enrolled.access_token}"}
            assert (
                client.get(
                    "/api/v1/policy/current",
                    headers={**dev_hdrs, "X-Device-Fingerprint": fp},
                ).status_code
                == 200
            )
            assert (
                client.get(
                    "/api/v1/policy/current",
                    headers={**dev_hdrs, "X-Device-Fingerprint": "b" * 64},
                ).status_code
                == 403
            )

            # Làm mới token thiết bị & thu hồi khi phụ huynh gỡ ghép đôi
            refreshed = enroll_client.refresh_tokens()
            assert refreshed.device_id == enrolled.device_id

            del_res = client.delete(
                f"/api/v1/enroll/devices/{enrolled.device_id}",
                headers=p_headers,
            )
            assert del_res.status_code == 200
            assert (
                client.get(
                    "/api/v1/policy/current",
                    headers={
                        "Authorization": f"Bearer {refreshed.access_token}",
                        "X-Device-Fingerprint": fp,
                    },
                ).status_code
                == 401
            )
    finally:
        login_rate_limiter.clear()
        app.dependency_overrides.pop(get_db, None)
        engine.dispose()
