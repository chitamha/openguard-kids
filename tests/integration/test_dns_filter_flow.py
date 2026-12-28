"""
Integration Test 3: Luồng lọc DNS End-to-End -> Sinkhole -> Event -> Server.
Phân hệ: tests/integration/test_dns_filter_flow.py (TV2 - Phú - 11/12/2026).

Tiêu chí nghiệm thu:
- Truy vấn UDP/DNS thật qua LocalDNSProxy nạp từ sample_domains.json.
- >= 95% trên 50 domain test bị chặn trả về Sinkhole 0.0.0.0 (A) / :: (AAAA).
- 0 dương tính giả (0% FP) trên 20 domain giáo dục + 7 miền cứu nạn NT6.
- SafeSearch CNAME rewrite & DoH canary NXDOMAIN hoạt động chính xác.
- Đẩy toàn bộ sự kiện web_blocked (FQDN thuần, NT2) qua LocalCache ->
  HeartbeatClient -> POST /api/v1/events/batch (idempotent) -> kiểm chứng
  trong SQLite WAL và API thống kê GET /api/v1/reports/children/{child_id}.
"""

from __future__ import annotations

import contextlib
import json
import socket
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from dnslib import QTYPE, RCODE, RR, A, DNSRecord
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy import event as sa_event
from sqlalchemy.orm import Session, sessionmaker

from agent.comm.heartbeat import HeartbeatClient
from agent.core.config import AgentConfig, AgentConfigManager
from agent.network.dns_proxy import LocalDNSProxy
from shared.nt6 import PROTECTED_DOMAINS
from agent.storage.local_cache import LocalCache
from server.app.api.v1.auth import login_rate_limiter
from server.app.db.base import Base
from server.app.db.session import get_db, set_sqlite_pragma
from server.app.main import app
from server.app.models.event import Event

REPO_ROOT = Path(__file__).resolve().parents[2]
SEED_FILE = REPO_ROOT / "server" / "app" / "seeds" / "sample_domains.json"
UPSTREAM_IP = "93.184.216.34"


@contextlib.contextmanager
def _mock_upstream_dns() -> Iterator[int]:
    """Khởi chạy máy chủ DNS UDP upstream giả lập trên localhost."""
    stop_evt = threading.Event()
    ready_evt = threading.Event()
    port_box: dict[str, int] = {"port": 0}

    def _serve() -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port_box["port"] = int(sock.getsockname()[1])
            sock.settimeout(0.1)
            ready_evt.set()
            while not stop_evt.is_set():
                try:
                    data, addr = sock.recvfrom(4096)
                except TimeoutError:
                    continue
                req = DNSRecord.parse(data)
                reply = req.reply()
                reply.add_answer(
                    RR(
                        rname=req.q.qname,
                        rtype=QTYPE.A,
                        rclass=1,
                        ttl=120,
                        rdata=A(UPSTREAM_IP),
                    )
                )
                sock.sendto(bytes(reply.pack()), addr)

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()
    assert ready_evt.wait(timeout=2.0)
    try:
        yield port_box["port"]
    finally:
        stop_evt.set()
        thread.join(timeout=2.0)


def _udp_query(port: int, domain: str, qtype: str = "A") -> DNSRecord:
    """Gửi truy vấn DNS UDP thật tới LocalDNSProxy và giải mã phản hồi."""
    packet = DNSRecord.question(domain, qtype).pack()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2.0)
        sock.sendto(packet, ("127.0.0.1", port))
        raw, _ = sock.recvfrom(4096)
    return DNSRecord.parse(raw)


def test_integration_dns_filter_50_blocked_20_edu_nt6_and_server_events(
    tmp_path: Path,
) -> None:
    """Integration Test 3: Lọc 50 miền cấm + 20 GD + 7 NT6 + đẩy về Server."""
    with open(SEED_FILE, encoding="utf-8") as handle:
        seed_data: dict[str, Any] = json.load(handle)

    all_entries: list[dict[str, Any]] = seed_data["test_domains"]
    blocked_pool = [
        str(e["domain"]).lower()
        for e in all_entries
        if str(e["action"]) in {"BLOCK_BY_DEFAULT", "BLOCK_DOH"}
    ]
    edu_pool = [
        str(e["domain"]).lower()
        for e in all_entries
        if str(e["category"]) == "education" and str(e["action"]) == "ALLOW"
    ]
    test_50_blocked = blocked_pool[:50]
    test_20_edu = edu_pool[:20]
    assert len(test_50_blocked) == 50
    assert len(test_20_edu) == 20

    # 1. Dựng SQLite WAL + FastAPI server + tài khoản phụ huynh + ghép đôi
    db_file = tmp_path / "integration_dns.db"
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
        with (
            _mock_upstream_dns() as upstream_port,
            TestClient(app, base_url="https://testserver") as client,
        ):
            reg = client.post(
                "/api/v1/auth/register",
                json={
                    "email": "it3_parent@ogk.vn",
                    "password": "StrongPassword123!",
                    "full_name": "Parent IT3",
                },
            )
            assert reg.status_code == 201
            tok = client.post(
                "/api/v1/auth/login",
                json={
                    "email": "it3_parent@ogk.vn",
                    "password": "StrongPassword123!",
                },
            ).json()["access_token"]
            client.cookies.clear()
            p_headers = {"Authorization": f"Bearer {tok}"}

            # Nạp seed tên miền lên Server
            seed_res = client.post("/api/v1/domains/seed", headers=p_headers)
            assert seed_res.status_code == 200
            assert seed_res.json()["total_rules"] >= 217

            child_id = int(
                client.post(
                    "/api/v1/policy/children",
                    json={"name": "Bé Minh", "age": 12},
                    headers=p_headers,
                ).json()["id"]
            )
            pin = client.post(
                "/api/v1/enroll/pin",
                json={"child_id": child_id, "device_name": "Laptop-IT3"},
                headers=p_headers,
            ).json()["pin_code"]
            fp = "e" * 64
            pair = client.post(
                "/api/v1/enroll/pair",
                json={
                    "pin_code": pin,
                    "device_fingerprint": fp,
                    "hostname": "LAPTOP-MINH",
                    "os_version": "Windows 11",
                },
            ).json()

            # 2. Khởi chạy LocalDNSProxy thật nạp từ sample_domains.json
            proxy = LocalDNSProxy.from_seed_file(
                SEED_FILE,
                host="127.0.0.1",
                port=0,
                upstream="127.0.0.1",
                upstream_port=upstream_port,
                resolve_safesearch_target=False,
                auto_whitelist_server=False,
            )
            proxy_thread = threading.Thread(target=proxy.start, daemon=True)
            proxy_thread.start()
            assert proxy.wait_until_ready(timeout=2.0)
            proxy_port = proxy.bound_port

            try:
                # 2a. 50 tên miền cấm -> Sinkhole 0.0.0.0 (đạt >= 95%)
                blocked_hits = 0
                safesearch_hits = 0
                for dom in test_50_blocked:
                    resp = _udp_query(proxy_port, dom, "A")
                    if (
                        resp.header.rcode == RCODE.NOERROR
                        and resp.rr
                        and str(resp.rr[0].rdata) == "0.0.0.0"
                    ):
                        blocked_hits += 1
                    elif resp.rr and resp.rr[0].rtype == QTYPE.CNAME:
                        safesearch_hits += 1
                block_rate = blocked_hits / len(test_50_blocked)
                assert block_rate >= 0.95, f"Block rate {block_rate:.2%} < 95%"
                assert blocked_hits + safesearch_hits == 50

                # Xác nhận AAAA sinkhole -> ::
                aaaa_resp = _udp_query(proxy_port, "tiktok.com", "AAAA")
                assert aaaa_resp.header.rcode == RCODE.NOERROR
                assert str(aaaa_resp.rr[0].rdata) == "::"

                # 2b. 20 tên miền giáo dục -> 0 dương tính giả (0% FP)
                false_positives = 0
                for edu_dom in test_20_edu:
                    resp = _udp_query(proxy_port, edu_dom, "A")
                    if not resp.rr or str(resp.rr[0].rdata) != UPSTREAM_IP:
                        false_positives += 1  # pragma: no cover
                assert false_positives == 0

                # 2c. 7 miền Whitelist tối thượng NT6 miễn nhiễm tuyệt đối
                for nt6_dom in sorted(
                    PROTECTED_DOMAINS | {"lms.hcmus.edu.vn"}
                ):
                    proxy.add_blocked_domain(nt6_dom)
                    resp = _udp_query(proxy_port, nt6_dom, "A")
                    assert str(resp.rr[0].rdata) == UPSTREAM_IP

                # 2d. SafeSearch CNAME & DoH Canary NXDOMAIN
                ss = _udp_query(proxy_port, "www.google.com", "A")
                assert ss.rr[0].rtype == QTYPE.CNAME
                canary = _udp_query(proxy_port, "use-application-dns.net", "A")
                assert canary.header.rcode == RCODE.NXDOMAIN
            finally:
                proxy.stop()
                proxy_thread.join(timeout=2.0)

            # 3. Đẩy sự kiện web_blocked từ LocalDNSProxy -> LocalCache ->
            #    HeartbeatClient -> FastAPI POST /api/v1/events/batch
            cache = LocalCache(tmp_path / "agent_it3.db")
            captured = list(proxy.blocked_events)
            assert len(captured) >= 50
            for ev in captured:
                cache.enqueue_event(
                    "web_blocked",
                    ev.subject,
                    duration_sec=0,
                    timestamp=ev.timestamp,
                )

            cfg_mgr = AgentConfigManager(
                tmp_path / "agent_it3.json",
                protect_fn=lambda b: b,
                unprotect_fn=lambda b: b,
                env={},
            )
            cfg_mgr.save(
                AgentConfig(
                    server_url="https://testserver",
                    device_id=str(pair["device_id"]),
                    access_token=str(pair["access_token"]),
                    refresh_token=str(pair["refresh_token"]),
                )
            )

            def _bridge_post(url: str, **kwargs: Any) -> Any:
                path = url.replace("https://testserver", "")
                return client.post(
                    path,
                    json=kwargs.get("json"),
                    headers=kwargs.get("headers"),
                )

            hb = HeartbeatClient(
                cfg_mgr,
                cache,
                device_fingerprint=fp,
                http_post=_bridge_post,
            )
            flush_res = hb.flush_events(batch_limit=200)
            assert flush_res.events_acked == len(captured)
            assert flush_res.stopped_on_error is False

            # 4. Kiểm chứng DB (NT2: chỉ FQDN thuần) & API /reports
            with session_factory() as db:
                stored = (
                    db.query(Event).filter(Event.child_id == child_id).all()
                )
                assert len(stored) == len(captured)
                for row in stored:
                    assert row.event_type == "blocked_domain"
                    assert "://" not in row.subject and "/" not in row.subject

            # 5. Kiểm chứng idempotency khi gửi lại cùng idempotency_key
            dup_payload = {
                "idempotency_key": "it3-fixed-idem-key-001",
                "device_id": str(pair["device_id"]),
                "events": [
                    {
                        "event_type": "web_blocked",
                        "subject": "tiktok.com",
                        "duration_sec": 0,
                    }
                ],
            }
            dev_headers = {
                "Authorization": f"Bearer {pair['access_token']}",
                "X-Device-Fingerprint": fp,
            }
            first = client.post(
                "/api/v1/events/batch", json=dup_payload, headers=dev_headers
            )
            second = client.post(
                "/api/v1/events/batch", json=dup_payload, headers=dev_headers
            )
            assert first.status_code == 200
            assert first.json()["deduplicated"] is False
            assert second.status_code == 200
            assert second.json()["deduplicated"] is True

            rep = client.get(
                f"/api/v1/reports/children/{child_id}/daily",
                headers=p_headers,
            )
            assert rep.status_code == 200
            rep_body = rep.json()
            assert rep_body["web_blocked_count"] == len(captured) + 1
            assert len(rep_body["top_blocked_domains"]) == 10
    finally:
        login_rate_limiter.clear()
        app.dependency_overrides.pop(get_db, None)
        engine.dispose()
