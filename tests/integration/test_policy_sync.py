"""
Integration Test 2 — Đồng bộ Chính sách HMAC & Cô lập Theo từng Hồ sơ Trẻ:
- Tách biệt DomainRule giữa Bé An (6-11 tuổi) và Bé Bình (14 tuổi) cũng như
  giữa hai gia đình khác nhau (chống IDOR HTTP 403).
- Đồng bộ danh sách blocked / whitelist / quota_limited / schedule_limited qua
  HeartbeatClient + AgentServiceCoordinator + LocalDNSProxy kèm kiểm định HMAC.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from dnslib import DNSRecord
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy import event as sa_event
from sqlalchemy.orm import Session, sessionmaker

from agent.comm.enroll_client import EnrollClient
from agent.comm.heartbeat import HeartbeatClient, PolicyIntegrityError
from agent.core.clock_guard import ClockGuard
from agent.core.config import AgentConfigManager
from agent.network.dns_proxy import LocalDNSProxy
from agent.service import AgentServiceCoordinator
from agent.storage.acl_manager import AclResult
from agent.storage.local_cache import LocalCache
from server.app.api.v1.auth import login_rate_limiter
from server.app.db.base import Base
from server.app.db.session import get_db, set_sqlite_pragma
from server.app.main import app


def test_integration_per_child_policy_sync_and_hmac_enforcement(
    tmp_path: Path,
) -> None:
    """Kiểm thử đồng bộ policy riêng theo trẻ, quota/schedule DNS & HMAC."""
    db_file = tmp_path / "policy_sync_it.db"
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

    try:
        with TestClient(app, base_url="https://testserver") as client:
            # Đăng ký 2 phụ huynh để kiểm chứng cô lập dữ liệu tên miền
            for mail, full in (
                ("parent.one@ogk.vn", "Parent One"),
                ("parent.two@ogk.vn", "Parent Two"),
            ):
                assert (
                    client.post(
                        "/api/v1/auth/register",
                        json={
                            "email": mail,
                            "password": "StrongPassword123!",
                            "full_name": full,
                        },
                    ).status_code
                    == 201
                )

            t1 = client.post(
                "/api/v1/auth/login",
                json={
                    "email": "parent.one@ogk.vn",
                    "password": "StrongPassword123!",
                },
            ).json()["access_token"]
            client.cookies.clear()
            t2 = client.post(
                "/api/v1/auth/login",
                json={
                    "email": "parent.two@ogk.vn",
                    "password": "StrongPassword123!",
                },
            ).json()["access_token"]
            client.cookies.clear()

            h1 = {"Authorization": f"Bearer {t1}"}
            h2 = {"Authorization": f"Bearer {t2}"}

            an_id = int(
                client.post(
                    "/api/v1/policy/children",
                    json={"name": "Be An", "age": 8},
                    headers=h1,
                ).json()["id"]
            )
            binh_id = int(
                client.post(
                    "/api/v1/policy/children",
                    json={"name": "Be Binh", "age": 14},
                    headers=h1,
                ).json()["id"]
            )

            # Cùng 1 domain nhưng cấu hình khác nhau cho Bé An và Bé Bình
            r_an = client.post(
                "/api/v1/domains",
                json={
                    "child_id": an_id,
                    "domain": "roblox.com",
                    "category": "online_games",
                    "access_mode": "block",
                    "notes": "Chan hoan toan cho Be An",
                },
                headers=h1,
            )
            assert r_an.status_code == 201

            r_binh_q = client.post(
                "/api/v1/domains",
                json={
                    "child_id": binh_id,
                    "domain": "roblox.com",
                    "category": "online_games",
                    "access_mode": "quota_limited",
                    "notes": "Cho phep theo quota ngay",
                },
                headers=h1,
            )
            assert r_binh_q.status_code == 201

            r_binh_s = client.post(
                "/api/v1/domains",
                json={
                    "child_id": binh_id,
                    "domain": "stream-it.example",
                    "category": "kids_entertainment",
                    "access_mode": "schedule_limited",
                    "notes": "Chi cho phep trong gio",
                },
                headers=h1,
            )
            assert r_binh_s.status_code == 201

            # Phụ huynh 2 không được phép xem/sửa luật của nhà 1 (403 IDOR)
            assert (
                client.get(
                    f"/api/v1/domains?child_id={binh_id}", headers=h2
                ).status_code
                == 403
            )
            assert (
                client.delete(
                    f"/api/v1/domains/{r_binh_q.json()['id']}", headers=h2
                ).status_code
                == 403
            )

            # Ghép đôi thiết bị cho Bé Bình và đồng bộ Policy + DNS Proxy
            pin = client.post(
                "/api/v1/enroll/pin",
                json={"child_id": binh_id, "device_name": "Binh-Laptop"},
                headers=h1,
            ).json()["pin_code"]
            fp = "c" * 64
            cfg_mgr = AgentConfigManager(
                tmp_path / "agent" / "config.json",
                protect_fn=lambda value: value,
                unprotect_fn=lambda value: value,
                env={"OGK_SERVER_URL": "https://testserver"},
            )
            enroll = EnrollClient(
                cfg_mgr,
                http_post=lambda url, json=None, **_kw: client.post(
                    url.replace("https://testserver", ""), json=json
                ),
                fingerprint_fn=lambda: fp,
            )
            enroll.pair(pin)

            cache = LocalCache(tmp_path / "agent" / "agent.db")
            guard = ClockGuard(cache=cache)
            proxy = LocalDNSProxy(
                port=0,
                resolve_safesearch_target=False,
                auto_whitelist_server=False,
            )

            hb = HeartbeatClient(
                cfg_mgr,
                cache,
                clock_guard=guard,
                device_fingerprint=fp,
                http_get=lambda url, headers=None, **_kw: client.get(
                    url.replace("https://testserver", ""), headers=headers
                ),
                http_post=lambda url, headers=None, json=None, **_kw: (
                    client.post(
                        url.replace("https://testserver", ""),
                        headers=headers,
                        json=json,
                    )
                ),
            )
            coord = AgentServiceCoordinator(
                data_dir=tmp_path / "agent",
                config_manager=cfg_mgr,
                cache=cache,
                clock_guard=guard,
                dns_proxy=proxy,
                heartbeat_client=hb,
                http_get=lambda url, **_kw: client.get(
                    url.replace("https://testserver", "")
                ),
                acl_applier=lambda d: AclResult(
                    True, str(d), ("ok",), 0, "ok"
                ),
                manage_dns_proxy=False,
            )
            coord.bootstrap()
            assert coord.sync_cloud_health() is True

            # Kiểm tra Bé Bình không kế thừa luật block cứng của Bé An
            assert proxy.is_blocked("roblox.com") is False
            assert "roblox.com" in proxy.quota_limited
            assert "stream-it.example" in proxy.schedule_limited

            proxy.set_quota_exceeded(True)
            assert proxy.is_blocked("roblox.com") is True
            q_pkt = DNSRecord.parse(
                proxy.handle_packet(
                    DNSRecord.question("roblox.com", "A").pack()
                )
            )
            assert str(q_pkt.rr[0].rdata) == "0.0.0.0"

            proxy.set_schedule_restricted(True)
            assert proxy.is_blocked("stream-it.example") is True
            # Whitelist NT6 111.vn luôn miễn trừ
            assert proxy.is_whitelisted("111.vn") is True
            assert proxy.is_blocked("111.vn") is False

            # Giả lập chữ ký HMAC giả -> HeartbeatClient từ chối ngay
            bad_hb = HeartbeatClient(
                cfg_mgr,
                cache,
                clock_guard=guard,
                device_fingerprint=fp,
                http_get=lambda _u, **_kw: type(
                    "_R",
                    (),
                    {
                        "status_code": 200,
                        "json": staticmethod(
                            lambda: {
                                **client.get(
                                    "/api/v1/policy/current",
                                    headers={
                                        "Authorization": (
                                            "Bearer "
                                            f"{cfg_mgr.load().access_token}"
                                        ),
                                        "X-Device-Fingerprint": fp,
                                    },
                                ).json(),
                                "hmac_signature": "f" * 64,
                            }
                        ),
                    },
                )(),
            )
            with pytest.raises(PolicyIntegrityError):
                bad_hb.sync_policy(cfg_mgr.load(), force=True)
    finally:
        login_rate_limiter.clear()
        app.dependency_overrides.pop(get_db, None)
        engine.dispose()
