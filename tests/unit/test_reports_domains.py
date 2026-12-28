"""
Unit Tests cho API Reports, Export (CSV/PDF), Domains, Dashboard UI
và TLS Certificate Pinning (TV2 - Phú - F2, F3, F5, NT2, NT5, NT6).
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import ipaddress
import json
import ssl
import threading
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import reportlab
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from dnslib import QTYPE, RR, A, DNSRecord
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy import event as sa_event
from sqlalchemy.orm import Session, sessionmaker

from agent.comm import (
    LETS_ENCRYPT_ISRG_ROOT_X1_SPKI,
    LETS_ENCRYPT_ISRG_ROOT_X2_SPKI,
    LETS_ENCRYPT_ROOT_SPKI_PINS,
    AgentWebSocketClient,
    CertificatePinningError,
    EnrollClient,
    EnrollmentError,
    HeartbeatClient,
    TlsPinningConfig,
    build_pinned_requests_session,
    build_pinned_ws_connection_class,
    build_ssl_context,
    compute_spki_sha256_pin,
    extract_spki_der_from_cert_der,
    normalize_spki_pin,
    pem_bundle_to_der_certs,
    verify_ca_bundle_pins,
    verify_peer_spki_pins,
    verify_websocket_tls_pin,
)
from agent.comm.tls_pinning import (
    extract_peer_chain_der,
    find_pinned_root_certs_der,
    resolve_default_tls_config,
)
from agent.core.clock_guard import ClockGuard
from agent.core.config import AgentConfig, AgentConfigManager
from agent.core.time_tracker import TimeTracker
from agent.ipc.pipe_client import NamedPipeClient
from agent.service import AgentServiceCoordinator
from agent.storage.local_cache import LocalCache
from server.app.api.v1.auth import login_rate_limiter
from server.app.api.v1.export import (
    register_report_fonts,
    render_report_pdf,
    sanitize_csv_cell,
)
from server.app.api.v1.reports import (
    _resolve_authorized_child,
    build_child_report,
    to_second_level_domain,
)
from server.app.db.base import Base
from server.app.db.session import get_db, set_sqlite_pragma
from server.app.main import app
from server.app.models.audit_log import AuditLog
from server.app.models.child import Child
from server.app.models.device import Device
from server.app.models.event import Event


def _register_and_login(
    client: TestClient, email: str, full_name: str
) -> dict[str, str]:
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": "StrongPassword123!",
            "full_name": full_name,
        },
    )
    assert reg.status_code == 201
    login = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "StrongPassword123!"},
    )
    assert login.status_code == 200
    token = login.json()["access_token"]
    client.cookies.clear()
    return {
        "Authorization": f"Bearer {token}",
        "X-Forwarded-For": "203.0.113.55",
    }


@pytest.fixture
def reports_env(
    tmp_path: Path,
) -> Iterator[
    tuple[
        TestClient,
        sessionmaker[Session],
        dict[str, str],
        dict[str, str],
    ]
]:
    """Khởi tạo SQLite WAL cô lập cùng 2 phụ huynh để kiểm thử IDOR."""
    db_file = tmp_path / "reports_test.db"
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
            h1 = _register_and_login(client, "p1_rep@ogk.vn", "Parent One")
            h2 = _register_and_login(client, "p2_rep@ogk.vn", "Parent Two")
            yield client, session_factory, h1, h2
    finally:
        login_rate_limiter.clear()
        app.dependency_overrides.pop(get_db, None)
        engine.dispose()


def _create_child_and_device(
    client: TestClient,
    headers: dict[str, str],
    name: str,
    age: int,
    fingerprint: str,
) -> tuple[int, str, dict[str, str]]:
    r_child = client.post(
        "/api/v1/policy/children",
        json={"name": name, "age": age},
        headers=headers,
    )
    assert r_child.status_code == 201
    child_id = int(r_child.json()["id"])

    r_pin = client.post(
        "/api/v1/enroll/pin",
        json={"child_id": child_id, "device_name": f"PC-{name}"},
        headers=headers,
    )
    assert r_pin.status_code == 200
    pin_code = r_pin.json()["pin_code"]

    r_pair = client.post(
        "/api/v1/enroll/pair",
        json={
            "pin_code": pin_code,
            "device_fingerprint": fingerprint,
            "hostname": f"HOST-{child_id}",
            "os_version": "Windows 11",
        },
    )
    assert r_pair.status_code == 200
    pair_body = r_pair.json()
    dev_headers = {
        "Authorization": f"Bearer {pair_body['access_token']}",
        "X-Device-Fingerprint": fingerprint,
    }
    return child_id, str(pair_body["device_id"]), dev_headers


def test_reports_daily_weekly_top10_idor_and_device_access(
    reports_env: tuple[
        TestClient,
        sessionmaker[Session],
        dict[str, str],
        dict[str, str],
    ],
) -> None:
    """Kiểm thử API /reports (ngày/tuần/tùy chọn, Top 10, NT5, chống IDOR)."""
    client, session_factory, h1, h2 = reports_env
    child1_id, dev1_id, dev1_headers = _create_child_and_device(
        client, h1, "Bé An", 11, "a" * 64
    )
    child2_id, _dev2_id, _dev2_headers = _create_child_and_device(
        client, h2, "Bé Bình", 13, "b" * 64
    )

    # Cập nhật hạn mức chính sách cho child1
    r_pol = client.put(
        f"/api/v1/policy/{child1_id}",
        json={
            "daily_limit_minutes": 90,
            "weekend_limit_minutes": 150,
            "safesearch_enforced": True,
        },
        headers=h1,
    )
    assert r_pol.status_code == 200

    anchor = datetime(2026, 12, 6, 10, 0, 0)
    with session_factory() as db:
        # 12 ứng dụng khác nhau để kiểm tra cắt đúng Top 10
        for idx in range(1, 13):
            db.add(
                Event(
                    device_id=dev1_id,
                    child_id=child1_id,
                    event_type="app_usage" if idx % 2 else "app_active",
                    subject=f"app{idx:02d}.exe",
                    duration_sec=idx * 60,
                    timestamp=anchor - timedelta(days=idx % 4),
                )
            )
        db.add(
            Event(
                device_id=dev1_id,
                child_id=child1_id,
                event_type="dns_tampered",
                subject="device",
                duration_sec=0,
                timestamp=anchor,
            )
        )
        db.add(
            Event(
                device_id=dev1_id,
                child_id=child1_id,
                event_type="app_blocked",
                subject="game_x.exe",
                duration_sec=0,
                timestamp=anchor,
            )
        )
        # 12 tên miền web_usage + web_blocked
        for idx in range(1, 13):
            db.add(
                Event(
                    device_id=dev1_id,
                    child_id=child1_id,
                    event_type="web_usage",
                    subject=f"site{idx:02d}.edu.vn",
                    duration_sec=idx * 30,
                    timestamp=anchor - timedelta(days=idx % 3),
                )
            )
        for dom, hits in (
            ("tiktok.com", 5),
            ("facebook.com", 3),
            ("roblox.com", 1),
        ):
            for _ in range(hits):
                db.add(
                    Event(
                        device_id=dev1_id,
                        child_id=child1_id,
                        event_type="web_blocked",
                        subject=dom,
                        duration_sec=0,
                        timestamp=anchor,
                    )
                )
        # Sự kiện ngoài khung 7 ngày (không được tính vào weekly)
        db.add(
            Event(
                device_id=dev1_id,
                child_id=child1_id,
                event_type="app_usage",
                subject="old_app.exe",
                duration_sec=9999,
                timestamp=anchor - timedelta(days=20),
            )
        )
        # Sự kiện lạ trong DB (nhánh bảo vệ etype không thuộc nhóm nào)
        db.add(
            Event(
                device_id=dev1_id,
                child_id=child1_id,
                event_type="heartbeat_ping",
                subject="agent.exe",
                duration_sec=0,
                timestamp=anchor,
            )
        )
        db.commit()

    # Chưa đăng nhập -> 401
    assert (
        client.get(f"/api/v1/reports/children/{child1_id}").status_code == 401
    )

    # Báo cáo tuần (7 ngày)
    r_week = client.get(
        f"/api/v1/reports/children/{child1_id}/weekly?target_date=2026-12-06",
        headers=h1,
    )
    assert r_week.status_code == 200
    weekly = r_week.json()
    assert weekly["period"] == "week"
    assert weekly["days"] == 7
    assert weekly["start_date"] == "2026-11-30"
    assert weekly["end_date"] == "2026-12-06"
    assert len(weekly["daily_usage"]) == 7
    assert weekly["daily_limit_minutes"] == 90
    assert weekly["weekend_limit_minutes"] == 150
    assert len(weekly["top_apps"]) == 10
    assert weekly["top_apps"][0]["subject"] == "app12.exe"
    assert weekly["top_apps"][0]["total_minutes"] == 12.0
    assert len(weekly["top_domains"]) == 10
    assert weekly["top_domains"][0]["subject"] == "site12.edu.vn"
    assert weekly["web_blocked_count"] == 9
    assert weekly["app_blocked_count"] == 1
    assert weekly["tamper_alert_count"] == 1
    assert weekly["total_blocked"] == 10
    assert weekly["top_blocked_domains"][0]["subject"] == "tiktok.com"
    assert weekly["top_blocked_domains"][0]["blocked_count"] == 5
    assert weekly["nt2_compliant"] is True

    # Báo cáo ngày (1 ngày) & tùy chọn days=3
    r_day = client.get(
        f"/api/v1/reports/children/{child1_id}/daily?target_date=2026-12-06",
        headers=h1,
    )
    assert r_day.status_code == 200
    assert r_day.json()["period"] == "day"
    assert len(r_day.json()["daily_usage"]) == 1

    r_custom = client.get(
        f"/api/v1/reports/children/{child1_id}"
        "?days=3&target_date=2026-12-06&top_n=5",
        headers=h1,
    )
    assert r_custom.status_code == 200
    assert r_custom.json()["period"] == "custom"
    assert len(r_custom.json()["daily_usage"]) == 3
    assert len(r_custom.json()["top_apps"]) == 5

    # Chống IDOR: phụ huynh 2 không xem được child1
    assert (
        client.get(
            f"/api/v1/reports/children/{child1_id}", headers=h2
        ).status_code
        == 403
    )

    # NT5: Thiết bị của chính child1 được xem báo cáo của mình, cấm xem child2
    assert (
        client.get(
            f"/api/v1/reports/children/{child1_id}", headers=dev1_headers
        ).status_code
        == 200
    )
    assert (
        client.get(
            f"/api/v1/reports/children/{child2_id}", headers=dev1_headers
        ).status_code
        == 403
    )

    # Nhánh device trỏ tới child_id đã bị xóa (404)
    with session_factory() as db:
        ghost_dev = Device(
            device_id="dev_ghost",
            child_id=999999,
            fingerprint_hash="f" * 64,
        )
        with pytest.raises(HTTPException) as exc_info:
            _resolve_authorized_child(db, 999999, (None, ghost_dev))
        assert exc_info.value.status_code == 404


def test_export_csv_pdf_sanitization_fonts_audit_and_ui_routes(
    reports_env: tuple[
        TestClient,
        sessionmaker[Session],
        dict[str, str],
        dict[str, str],
    ],
) -> None:
    """Kiểm thử xuất CSV/PDF (chống Formula/XML injection), font & HTML UI."""
    client, session_factory, h1, h2 = reports_env
    assert sanitize_csv_cell("normal.exe") == "normal.exe"
    assert sanitize_csv_cell("") == ""
    for dangerous in ("=CMD()", "+1+1", "-2", "@SUM(A1)", "\tabc", "\rxyz"):
        assert sanitize_csv_cell(dangerous) == f"'{dangerous}"

    child_id, dev_id, _ = _create_child_and_device(
        client, h1, "=Bé <An> & Em", 10, "c" * 64
    )
    empty_child_id, _, _ = _create_child_and_device(
        client, h1, "Bé Trống", 8, "d" * 64
    )

    with session_factory() as db:
        db.add(
            Event(
                device_id=dev_id,
                child_id=child_id,
                event_type="app_usage",
                subject="code.exe",
                duration_sec=1800,
                timestamp=datetime(2026, 12, 6, 9, 0, 0),
            )
        )
        db.add(
            Event(
                device_id=dev_id,
                child_id=child_id,
                event_type="web_blocked",
                subject="tiktok.com",
                duration_sec=0,
                timestamp=datetime(2026, 12, 6, 9, 15, 0),
            )
        )
        db.commit()

    # Xuất CSV
    r_csv = client.get(
        f"/api/v1/export/children/{child_id}/csv?target_date=2026-12-06",
        headers=h1,
    )
    assert r_csv.status_code == 200
    assert r_csv.headers["content-type"].startswith("text/csv")
    assert r_csv.headers["x-content-type-options"] == "nosniff"
    assert (
        f"ogk_report_child_{child_id}_"
        in r_csv.headers["content-disposition"]
    )
    assert r_csv.content.startswith(b"\xef\xbb\xbf")
    csv_text = r_csv.content.decode("utf-8-sig")
    assert "'=Bé <An> & Em" in csv_text
    assert "TOP_APPS" in csv_text and "code.exe" in csv_text
    assert "TOP_BLOCKED_DOMAINS" in csv_text and "tiktok.com" in csv_text

    # Xuất PDF có dữ liệu & ký tự XML đặc biệt (<, >, &)
    r_pdf = client.get(
        f"/api/v1/export/children/{child_id}/pdf?target_date=2026-12-06",
        headers=h1,
    )
    assert r_pdf.status_code == 200
    assert r_pdf.headers["content-type"] == "application/pdf"
    assert r_pdf.content.startswith(b"%PDF-")
    assert len(r_pdf.content) > 800

    # Xuất PDF hồ sơ rỗng + fallback font Helvetica + TTF ReportLab Vera
    r_pdf_empty = client.get(
        f"/api/v1/export/children/{empty_child_id}/pdf?target_date=2026-12-06",
        headers=h1,
    )
    assert r_pdf_empty.status_code == 200
    assert r_pdf_empty.content.startswith(b"%PDF-")

    with session_factory() as db:
        child_obj = db.query(Child).filter(Child.id == child_id).first()
        assert child_obj is not None
        report_obj = build_child_report(
            db, child_obj, target_date=datetime(2026, 12, 6).date()
        )
    pdf_fallback = render_report_pdf(report_obj, font_candidates=())
    assert pdf_fallback.startswith(b"%PDF-")

    vera_dir = Path(reportlab.__file__).resolve().parent / "fonts"
    vera_reg = str(vera_dir / "Vera.ttf")
    vera_bd = str(vera_dir / "VeraBd.ttf")
    fam1, bold1, ok1 = register_report_fonts(
        [("OGKUnitTestVera", vera_reg, vera_bd)]
    )
    fam2, bold2, ok2 = register_report_fonts(
        [("OGKUnitTestVera", vera_reg, vera_bd)]
    )
    assert (fam1, bold1, ok1) == (
        "OGKUnitTestVera",
        "OGKUnitTestVera-Bold",
        True,
    )
    assert (fam2, bold2, ok2) == (fam1, bold1, True)

    # Mặc định ưu tiên Be Vietnam Pro đóng gói cùng dashboard/static/fonts
    bvp_fam, bvp_bold, bvp_ok = register_report_fonts()
    assert (bvp_fam, bvp_bold, bvp_ok) == (
        "OGKReportBeVietnamPro",
        "OGKReportBeVietnamPro-Bold",
        True,
    )

    # IDOR trên export
    assert (
        client.get(
            f"/api/v1/export/children/{child_id}/csv", headers=h2
        ).status_code
        == 403
    )
    assert (
        client.get(
            f"/api/v1/export/children/{child_id}/pdf", headers=h2
        ).status_code
        == 403
    )

    # Kiểm tra ghi audit_logs NT5
    with session_factory() as db:
        actions = {row.action for row in db.query(AuditLog).all()}
        assert {"EXPORT_REPORT_CSV", "EXPORT_REPORT_PDF"} <= actions

    # Kiểm tra 2 trang Web UI + file charts.js & API domains kết hợp SafeSearch
    rep_html = client.get("/dashboard/reports")
    assert rep_html.status_code == 200
    assert "chart-daily-usage" in rep_html.text
    assert "/dashboard/static/js/charts.js" in rep_html.text
    assert "btn-export-pdf" in rep_html.text

    dom_html = client.get("/dashboard/domains")
    assert dom_html.status_code == 200
    assert "nt6-chip-list" in dom_html.text
    assert "ss-toggle-input" in dom_html.text
    assert "category-cards-grid" in dom_html.text

    js_res = client.get("/dashboard/static/js/charts.js")
    assert js_res.status_code == 200
    assert "OpenGuardCharts" in js_res.text

    # Xác nhận API domains + bảo vệ NT6 111.vn + SafeSearch toggle
    r_seed = client.post("/api/v1/domains/seed", headers=h1)
    assert r_seed.status_code == 200
    assert r_seed.json()["total_rules"] == 217
    r_nt6 = client.post(
        "/api/v1/domains",
        json={
            "domain": "111.vn",
            "category": "social_media",
            "is_blocked": True,
            "is_whitelist": False,
        },
        headers=h1,
    )
    assert r_nt6.status_code == 403
    r_ss = client.put(
        f"/api/v1/policy/{child_id}",
        json={"safesearch_enforced": False},
        headers=h1,
    )
    assert r_ss.status_code == 200
    assert r_ss.json()["safesearch_enforced"] is False


def _gen_ca_and_leaf(
    tmp_path: Path, prefix: str
) -> tuple[
    Path, Path, Path, bytes, bytes, rsa.RSAPrivateKey, x509.Certificate
]:
    """Sinh cặp Root CA tự ký & Leaf cert hợp lệ cho 127.0.0.1."""
    now = datetime.now(UTC)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, f"OGK-{prefix}-CA")]
    )
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        .sign(ca_key, hashes.SHA256())
    )
    leaf_cert, leaf_key = _sign_leaf(ca_key, ca_cert, f"leaf-{prefix}")

    ca_pem = tmp_path / f"{prefix}_ca.pem"
    leaf_pem = tmp_path / f"{prefix}_leaf.pem"
    key_pem = tmp_path / f"{prefix}_leaf.key"
    ca_pem.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    leaf_pem.write_bytes(leaf_cert.public_bytes(serialization.Encoding.PEM))
    key_pem.write_bytes(
        leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return (
        ca_pem,
        leaf_pem,
        key_pem,
        ca_cert.public_bytes(serialization.Encoding.DER),
        leaf_cert.public_bytes(serialization.Encoding.DER),
        ca_key,
        ca_cert,
    )


def _sign_leaf(
    ca_key: rsa.RSAPrivateKey,
    ca_cert: x509.Certificate,
    cn: str,
) -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
    now = datetime.now(UTC)
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    san = x509.SubjectAlternativeName(
        [
            x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
            x509.DNSName("localhost"),
        ]
    )
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=15))
        .add_extension(san, critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    return leaf_cert, leaf_key


def _expected_crypto_pin(cert_der: bytes) -> str:
    cert = x509.load_der_x509_certificate(cert_der)
    spki = cert.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return "sha256/" + base64.b64encode(hashlib.sha256(spki).digest()).decode()


@contextlib.contextmanager
def _run_https_server(cert_file: Path, key_file: Path) -> Iterator[str]:
    """Khởi chạy HTTPS server cục bộ nhỏ gọn phục vụ test TLS pinning."""

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = json.dumps(
                {
                    "status": "healthy",
                    "timestamp": datetime.now(UTC).isoformat(),
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            if self.path.endswith("/enroll/pair"):
                payload: dict[str, Any] = {
                    "device_id": "dev_tls_01",
                    "child_id": 1,
                    "access_token": "tok_a",
                    "refresh_token": "tok_r",
                    "policy_version": 1,
                    "hmac_secret": "s" * 64,
                }
            else:
                payload = {
                    "status": "ok",
                    "accepted_count": 1,
                    "deduplicated": False,
                }
            body = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            return None

    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
    with ThreadingHTTPServer(("127.0.0.1", 0), _Handler) as httpd:
        httpd.socket = srv_ctx.wrap_socket(httpd.socket, server_side=True)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"https://127.0.0.1:{port}"
        finally:
            httpd.shutdown()
            thread.join(timeout=2.0)


def test_tls_pinning_asn1_helpers_and_configs(tmp_path: Path) -> None:
    """Kiểm thử parser ASN.1 DER thuần stdlib, normalize pin & presets."""
    ca_pem, _, _, ca_der, leaf_der, _, _ = _gen_ca_and_leaf(tmp_path, "u")

    # Đối chiếu bit-for-bit với cryptography.x509
    assert compute_spki_sha256_pin(ca_der) == _expected_crypto_pin(ca_der)
    assert compute_spki_sha256_pin(leaf_der) == _expected_crypto_pin(leaf_der)

    # Kiểm tra giả lập X.509 v1 (không có trường version [0] 0xA0)
    spki_tlv = bytes([0x30, 0x03, 0x05, 0x00, 0x00])
    five_nulls = bytes([0x05, 0x00]) * 5
    tbs_body = five_nulls + spki_tlv
    tbs = bytes([0x30, len(tbs_body)]) + tbs_body
    fake_v1_cert = bytes([0x30, len(tbs)]) + tbs
    assert extract_spki_der_from_cert_der(fake_v1_cert) == spki_tlv

    # Các đầu vào DER lỗi
    for bad_der in (
        b"\x30",
        b"\x30\x80\x00",
        b"\x30\x85\x00\x00\x00\x00\x01",
        b"\x30\x10\x00",
        b"\x31\x00",
        b"\x30\x02\x31\x00",
        bytes([0x30, 14, 0x30, 12]) + five_nulls + bytes([0x05, 0x00]),
    ):
        with pytest.raises(ValueError):
            extract_spki_der_from_cert_der(bad_der)

    # Chuẩn hóa SPKI pin
    digest = hashlib.sha256(b"openguard").digest()
    expected_b64 = "sha256/" + base64.b64encode(digest).decode("ascii")
    assert normalize_spki_pin(expected_b64) == expected_b64
    assert normalize_spki_pin(f"sha256:{digest.hex()}") == expected_b64
    assert normalize_spki_pin(digest.hex().upper()) == expected_b64
    for bad_pin in (
        "sha256/!!!not-base64!!!",
        "sha256/" + base64.b64encode(b"short").decode("ascii"),
        "md5/abcdef",
    ):
        with pytest.raises(ValueError):
            normalize_spki_pin(bad_pin)

    assert len(LETS_ENCRYPT_ROOT_SPKI_PINS) == 2
    assert normalize_spki_pin(LETS_ENCRYPT_ISRG_ROOT_X1_SPKI).startswith(
        "sha256/"
    )
    assert normalize_spki_pin(LETS_ENCRYPT_ISRG_ROOT_X2_SPKI).startswith(
        "sha256/"
    )

    # verify_ca_bundle_pins & pem_bundle_to_der_certs
    ca_pin = compute_spki_sha256_pin(ca_der)
    pem_certs = pem_bundle_to_der_certs(ca_pem.read_text(encoding="utf-8"))
    assert len(pem_certs) == 1
    assert verify_ca_bundle_pins(str(ca_pem), [ca_pin]) == [ca_pin]
    with pytest.raises(CertificatePinningError, match="not found"):
        verify_ca_bundle_pins(str(tmp_path / "missing.pem"), [ca_pin])

    empty_pem = tmp_path / "empty.pem"
    empty_pem.write_text("no cert here", encoding="utf-8")
    with pytest.raises(CertificatePinningError, match="no valid PEM"):
        verify_ca_bundle_pins(str(empty_pem), [ca_pin])

    with pytest.raises(CertificatePinningError, match="mismatch"):
        verify_ca_bundle_pins(str(ca_pem), [expected_b64])

    # verify_peer_spki_pins & extract_peer_chain_der (Python 3.13+ full chain)
    with pytest.raises(CertificatePinningError, match="not present"):
        verify_peer_spki_pins([], [ca_pin])
    assert verify_peer_spki_pins([leaf_der, ca_der], [ca_pin]) == ca_pin
    with pytest.raises(CertificatePinningError, match="mismatch"):
        verify_peer_spki_pins([leaf_der], [expected_b64])

    fake_ssl_chain = SimpleNamespace(
        get_verified_chain=lambda: [leaf_der, ca_der],
        getpeercert=lambda binary_form=True: leaf_der,
    )
    assert extract_peer_chain_der(fake_ssl_chain) == [leaf_der, ca_der]
    fake_ssl_empty_chain = SimpleNamespace(
        get_verified_chain=list,
        getpeercert=lambda binary_form=True: None,
    )
    assert extract_peer_chain_der(fake_ssl_empty_chain) == []

    # Presets & from_env & build_ssl_context (kể cả Root CA pin trên Py 3.11+)
    assert find_pinned_root_certs_der([]) == []
    ca_pem_text = ca_pem.read_text(encoding="utf-8")
    custom_roots = find_pinned_root_certs_der(
        [ca_pin], extra_pem_bundles=[ca_pem_text, ca_pem_text]
    )
    assert len(custom_roots) == 1
    le_roots = find_pinned_root_certs_der(LETS_ENCRYPT_ROOT_SPKI_PINS)
    assert len(le_roots) == 2

    le_cfg = TlsPinningConfig.for_letsencrypt_cloud()
    assert le_cfg.has_custom_tls is True
    assert le_cfg.requires_peer_pin_check is True
    ctx_le = build_ssl_context(le_cfg)
    assert ctx_le.minimum_version == ssl.TLSVersion.TLSv1_2
    assert ctx_le._pinned_via_ca_store is True
    assert ctx_le._verify_peer_pin is False
    assert len(ctx_le.get_ca_certs(binary_form=True)) == 2

    unmatched_cfg = TlsPinningConfig(pinned_spki_sha256=(expected_b64,))
    ctx_unmatched = build_ssl_context(unmatched_cfg)
    assert ctx_unmatched._pinned_via_ca_store is False
    assert ctx_unmatched._verify_peer_pin is True

    plain_ctx = build_ssl_context(TlsPinningConfig())
    assert plain_ctx._pinned_via_ca_store is False

    ws_pinned_ctx = SimpleNamespace(
        transport=SimpleNamespace(
            get_extra_info=lambda _k: SimpleNamespace(context=ctx_le)
        )
    )
    assert verify_websocket_tls_pin(ws_pinned_ctx, le_cfg) is None

    lab_cfg = TlsPinningConfig.for_local_lab_ca(
        str(ca_pem), pinned_spki_sha256=[ca_pin]
    )
    assert lab_cfg.requires_peer_pin_check is False

    env_cfg = TlsPinningConfig.from_env(
        {
            "OGK_VERIFY_TLS": "false",
            "OGK_CA_BUNDLE": "   ",
            "OGK_TLS_SPKI_PINS": f"{ca_pin}, ",
            "OGK_TLS_PIN_MODE": "strict_peer",
        }
    )
    assert env_cfg.verify_tls is False
    assert env_cfg.ca_bundle_path is None
    assert env_cfg.requires_peer_pin_check is False
    assert build_ssl_context(env_cfg).verify_mode == ssl.CERT_NONE

    with pytest.raises(CertificatePinningError, match="not found"):
        build_ssl_context(
            TlsPinningConfig.for_local_lab_ca(str(tmp_path / "no_ca.pem"))
        )


def test_tls_pinning_live_https_renewal_mitm_and_websocket(
    tmp_path: Path,
) -> None:
    """Kiểm thử live HTTPS: gia hạn cert CA pin, strict pin, chặn MITM, WSS."""
    ca_pem, leaf1_pem, leaf1_key, ca_der, leaf1_der, ca_key, ca_cert = (
        _gen_ca_and_leaf(tmp_path, "lab")
    )
    _, rogue_pem, rogue_key, _, rogue_der, _, _ = _gen_ca_and_leaf(
        tmp_path, "rogue"
    )
    # Chứng chỉ leaf gia hạn mới (key khác, vẫn do cùng Root CA ký)
    leaf2_cert, leaf2_key = _sign_leaf(ca_key, ca_cert, "leaf-renewed")
    leaf2_pem = tmp_path / "lab_leaf2.pem"
    leaf2_key_pem = tmp_path / "lab_leaf2.key"
    leaf2_pem.write_bytes(leaf2_cert.public_bytes(serialization.Encoding.PEM))
    leaf2_key_pem.write_bytes(
        leaf2_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )

    ca_pin = compute_spki_sha256_pin(ca_der)
    leaf1_pin = compute_spki_sha256_pin(leaf1_der)

    ca_pin_cfg = TlsPinningConfig.for_local_lab_ca(
        str(ca_pem), pinned_spki_sha256=[ca_pin]
    )
    strict_leaf1_cfg = TlsPinningConfig.for_local_lab_ca(
        str(ca_pem),
        pinned_spki_sha256=[leaf1_pin],
        pin_mode="strict_peer",
    )

    # 1. Leaf #1 khớp cả CA pin lẫn strict leaf pin (test Enroll + Heartbeat)
    with _run_https_server(leaf1_pem, leaf1_key) as base_url:
        cfg_mgr = AgentConfigManager(
            tmp_path / "agent_cfg.json",
            protect_fn=lambda b: b,
            unprotect_fn=lambda b: b,
            env={},
        )
        cfg_mgr.save(AgentConfig(server_url=base_url))

        enroll = EnrollClient(cfg_mgr, tls_config=strict_leaf1_cfg)
        enrolled = enroll.pair("12345678", server_url=base_url)
        assert enrolled.device_id == "dev_tls_01"

        cache = LocalCache(tmp_path / "agent.db")
        cache.enqueue_event("web_blocked", "tiktok.com", duration_sec=0)
        hb = HeartbeatClient(cfg_mgr, cache, tls_config=ca_pin_cfg)
        healthy, _, err = hb.check_health_and_sync_clock()
        assert healthy is True and err == ""
        flush = hb.flush_events()
        assert flush.events_acked == 1
        assert flush.stopped_on_error is False

    # 2. Leaf #2 (tự gia hạn 90 ngày, cùng Root CA):
    #    - CA pin VẪN PASS
    #    - strict leaf #1 pin BỊ TỪ CHỐI NGAY (CertificatePinningError)
    with _run_https_server(leaf2_pem, leaf2_key_pem) as base_url:
        with build_pinned_requests_session(ca_pin_cfg) as sess_ok:
            res_ok = sess_ok.get(f"{base_url}/health", timeout=3)
            assert res_ok.status_code == 200
        with (
            build_pinned_requests_session(strict_leaf1_cfg) as sess_fail,
            pytest.raises(requests.exceptions.SSLError),
        ):
            sess_fail.get(f"{base_url}/health", timeout=3)

    # 3. MITM chứng chỉ giả ký bởi Rogue CA -> EnrollClient từ chối ngay
    with _run_https_server(rogue_pem, rogue_key) as rogue_url:
        cfg_mgr2 = AgentConfigManager(
            tmp_path / "agent_cfg2.json",
            protect_fn=lambda b: b,
            unprotect_fn=lambda b: b,
            env={},
        )
        enroll_rogue = EnrollClient(cfg_mgr2, tls_config=ca_pin_cfg)
        with pytest.raises(EnrollmentError) as exc_info:
            enroll_rogue.pair("12345678", server_url=rogue_url)
        assert exc_info.value.error_code == "SERVER_UNREACHABLE"

    # 4. WebSocket WSS SPKI pinning
    assert verify_websocket_tls_pin(SimpleNamespace(), None) is None
    assert verify_websocket_tls_pin(SimpleNamespace(), ca_pin_cfg) is None
    with pytest.raises(CertificatePinningError, match="Unable to inspect"):
        verify_websocket_tls_pin(
            SimpleNamespace(transport=None), strict_leaf1_cfg
        )

    def _make_fake_ws(der_bytes: bytes) -> Any:
        ssl_obj = SimpleNamespace(
            getpeercert=lambda binary_form=True: der_bytes
        )
        transport = SimpleNamespace(get_extra_info=lambda _k: ssl_obj)
        return SimpleNamespace(transport=transport)

    assert (
        verify_websocket_tls_pin(_make_fake_ws(leaf1_der), strict_leaf1_cfg)
        == leaf1_pin
    )

    ws_cfg_mgr = AgentConfigManager(
        tmp_path / "ws_cfg.json",
        protect_fn=lambda b: b,
        unprotect_fn=lambda b: b,
        env={},
    )
    ws_cfg_mgr.save(
        AgentConfig(
            server_url="https://127.0.0.1:8443",
            device_id="dev_ws_1",
            access_token="tok_ws",
        )
    )
    statuses: list[str] = []

    @contextlib.asynccontextmanager
    async def _rogue_ws_connect(_url: str, **_kw: Any) -> Any:
        yield _make_fake_ws(rogue_der)

    ws_client = AgentWebSocketClient(
        ws_cfg_mgr,
        lambda _m: {"status": "EXECUTED"},
        connect_fn=_rogue_ws_connect,
        tls_config=strict_leaf1_cfg,
        ping_interval_sec=0.05,
        backoff_base_sec=0.005,
        backoff_max_sec=0.01,
        on_status_change=statuses.append,
    )
    strict_kw = ws_client.build_connect_kwargs(
        ws_cfg_mgr.load(), "wss://127.0.0.1:8443/ws/commands"
    )
    assert "create_connection" in strict_kw
    asyncio.run(ws_client.run(max_attempts=1))
    assert "CONNECTED" not in statuses

    # Xác minh PinnedWebSocketConnection chặn TRƯỚC khi gửi Authorization
    sent_headers: list[Any] = []

    class _FakeBaseConn:
        def __init__(self, der_bytes: bytes) -> None:
            ssl_obj = SimpleNamespace(
                getpeercert=lambda binary_form=True: der_bytes
            )
            self.transport = SimpleNamespace(get_extra_info=lambda _k: ssl_obj)

        async def handshake(
            self,
            additional_headers: Any = None,
            *_args: Any,
            **_kwargs: Any,
        ) -> str:
            sent_headers.append(additional_headers)
            return "ok"

    pinned_cls = build_pinned_ws_connection_class(
        strict_leaf1_cfg, base_cls=_FakeBaseConn
    )

    async def _exercise_pre_auth_ws_pin() -> None:
        bad_conn = pinned_cls(rogue_der)
        with pytest.raises(CertificatePinningError):
            await bad_conn.handshake(
                additional_headers={"Authorization": "Bearer secret_jwt"}
            )
        assert sent_headers == []

        ok_conn = pinned_cls(leaf1_der)
        assert (
            await ok_conn.handshake(
                additional_headers={"Authorization": "Bearer secret_jwt"}
            )
            == "ok"
        )
        assert sent_headers == [{"Authorization": "Bearer secret_jwt"}]

    asyncio.run(_exercise_pre_auth_ws_pin())

    # Thực nghiệm WSS thật với leaf #2 (cùng CA, khác pin strict_peer):
    # Server tuyệt đối không nhận được byte HTTP/Authorization nào
    async def _exercise_real_wss_no_auth_leak() -> None:
        server_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_ssl.load_cert_chain(str(leaf2_pem), str(leaf2_key_pem))
        received_chunks: list[bytes] = []

        async def _handle_tls(
            reader: asyncio.StreamReader,
            writer: asyncio.StreamWriter,
        ) -> None:
            try:
                chunk = await asyncio.wait_for(reader.read(4096), timeout=1.0)
                if chunk:  # pragma: no cover
                    received_chunks.append(chunk)
            except (TimeoutError, OSError):  # pragma: no cover
                pass
            finally:
                writer.close()
                await writer.wait_closed()

        srv = await asyncio.start_server(
            _handle_tls, "127.0.0.1", 0, ssl=server_ssl
        )
        port = srv.sockets[0].getsockname()[1]
        url = f"wss://127.0.0.1:{port}/ws/commands"
        kw = ws_client.build_connect_kwargs(ws_cfg_mgr.load(), url)
        import websockets

        try:
            with pytest.raises(CertificatePinningError):
                async with websockets.connect(url, **kw):
                    pass  # pragma: no cover
        finally:
            srv.close()
            await srv.wait_closed()

        assert received_chunks == []

    asyncio.run(_exercise_real_wss_no_auth_leak())


def test_generate_pdf_m1_to_m6_and_m4_latency_benchmark(
    tmp_path: Path,
) -> None:
    """Kiểm thử đo M4 độ trễ DNS (p50/p95) và xuất PDF đầy đủ M1–M6."""
    from scripts import generate_pdf as pdf_mod

    with pytest.raises(ValueError, match="empty"):
        pdf_mod.compute_percentile([], 50.0)
    assert pdf_mod.compute_percentile([2.5], 95.0) == 2.5
    with pytest.raises(ValueError, match="sample_count"):
        pdf_mod.measure_dns_latency(0)

    lat_json = tmp_path / "m4.json"
    out_pdf = tmp_path / "report_m1_m6.pdf"
    rc = pdf_mod.main(
        [
            "--measure-m4",
            "5",
            "--latency-json",
            str(lat_json),
            "--out",
            str(out_pdf),
        ]
    )
    assert rc == 0
    assert lat_json.is_file()
    data = json.loads(lat_json.read_text(encoding="utf-8"))
    assert data["sample_count"] == 5
    assert data["without_agent"]["count"] == 5
    allowed_stats = data["with_agent_allowed"]
    assert allowed_stats["p95_ms"] >= allowed_stats["p50_ms"]
    assert out_pdf.is_file() and out_pdf.read_bytes().startswith(b"%PDF-")

    # Kiểm tra hằng số thống kê Reports F3 (clock/dns_tampered & web)
    from server.app.api.v1.reports import (
        ACTIVE_EVENT_TYPES,
        APP_EVENT_TYPES,
        SECURITY_ALERT_EVENT_TYPES,
        WEB_EVENT_TYPES,
    )

    assert "dns_tampered" in SECURITY_ALERT_EVENT_TYPES
    assert "domain_query" in WEB_EVENT_TYPES
    assert "app_start" in APP_EVENT_TYPES
    assert "app_stop" in ACTIVE_EVENT_TYPES

    # Phủ nhánh thiếu file agent_m4 / ws_m4 trong generate_pdf.py (100% cov)
    out_pdf_missing = tmp_path / "report_missing_optional.pdf"
    pdf_mod.build_pdf(
        str(out_pdf_missing),
        latency_json_path=str(lat_json),
        agent_metrics_path=tmp_path / "no_agent.json",
        ws_metrics_path=tmp_path / "no_ws.json",
    )
    assert out_pdf_missing.is_file()
    assert out_pdf_missing.read_bytes().startswith(b"%PDF-")

    # Phủ nhánh đăng ký TTF trên cả Linux CI (không có C:\Windows\Fonts)
    vera_dir = Path(reportlab.__file__).resolve().parent / "fonts"
    f_reg, f_bold, f_mono = pdf_mod._register_fonts(
        fonts_dir=str(vera_dir),
        candidates=(
            ("OGKPDFVera", "Vera.ttf"),
            ("OGKPDFVeraBd", "VeraBd.ttf"),
            ("OGKPDFVeraMono", "Vera.ttf"),
        ),
    )
    assert (f_reg, f_bold, f_mono) == (
        "OGKPDFVera",
        "OGKPDFVeraBd",
        "OGKPDFVeraMono",
    )


def test_reports_blocked_only_mixed_sld_ranking_and_idempotent_sync(
    reports_env: tuple[
        TestClient,
        sessionmaker[Session],
        dict[str, str],
        dict[str, str],
    ],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Kiểm thử tách sự kiện chặn, gộp SLD trước Top 10 & đồng bộ Agent."""
    client, session_factory, h1, _h2 = reports_env

    # Chuẩn hóa tên miền cấp hai (wildcard, đơn tầng, đa tầng .edu.vn)
    assert to_second_level_domain("*.Sub.Example.COM.") == "example.com"
    assert to_second_level_domain("example.com") == "example.com"
    assert to_second_level_domain("lms.hcmus.edu.vn") == "hcmus.edu.vn"
    assert to_second_level_domain("a.example.com") == "example.com"

    # 1. Chỉ có 1 app_blocked & 1 web_blocked -> top_apps/top_domains rỗng
    blk_child, blk_dev, _ = _create_child_and_device(
        client, h1, "Bé Chặn", 10, "1" * 64
    )
    day_ts = datetime(2026, 12, 10, 8, 0, 0)
    with session_factory() as db:
        db.add(
            Event(
                device_id=blk_dev,
                child_id=blk_child,
                event_type="app_blocked",
                subject="game.exe",
                duration_sec=0,
                timestamp=day_ts,
            )
        )
        db.add(
            Event(
                device_id=blk_dev,
                child_id=blk_child,
                event_type="web_blocked",
                subject="blocked.net",
                duration_sec=0,
                timestamp=day_ts,
            )
        )
        db.commit()

    r_blk = client.get(
        f"/api/v1/reports/children/{blk_child}/daily?target_date=2026-12-10",
        headers=h1,
    )
    assert r_blk.status_code == 200
    blk_body = r_blk.json()
    assert blk_body["total_active_seconds"] == 0
    assert blk_body["total_blocked"] == 2
    assert blk_body["app_blocked_count"] == 1
    assert blk_body["web_blocked_count"] == 1
    assert blk_body["top_apps"] == []
    assert blk_body["top_domains"] == []
    assert len(blk_body["top_blocked_domains"]) == 1
    assert blk_body["top_blocked_domains"][0]["subject"] == "blocked.net"

    # 2. Dữ liệu hỗn hợp + nhiều miền con + >10 miền cấp hai khác nhau
    with session_factory() as db:
        db.add(
            Event(
                device_id=blk_dev,
                child_id=blk_child,
                event_type="app_usage",
                subject="game.exe",
                duration_sec=300,
                timestamp=day_ts,
            )
        )
        db.add(
            Event(
                device_id=blk_dev,
                child_id=blk_child,
                event_type="app_blocked",
                subject="never_used.exe",
                duration_sec=0,
                timestamp=day_ts,
            )
        )
        db.add(
            Event(
                device_id=blk_dev,
                child_id=blk_child,
                event_type="web_usage",
                subject="a.example.com",
                duration_sec=480,
                timestamp=day_ts,
            )
        )
        db.add(
            Event(
                device_id=blk_dev,
                child_id=blk_child,
                event_type="web_usage",
                subject="b.example.com",
                duration_sec=420,
                timestamp=day_ts,
            )
        )
        db.add(
            Event(
                device_id=blk_dev,
                child_id=blk_child,
                event_type="web_blocked",
                subject="ads.example.com",
                duration_sec=0,
                timestamp=day_ts,
            )
        )
        db.add(
            Event(
                device_id=blk_dev,
                child_id=blk_child,
                event_type="web_usage",
                subject="other.net",
                duration_sec=600,
                timestamp=day_ts,
            )
        )
        for idx in range(1, 11):
            db.add(
                Event(
                    device_id=blk_dev,
                    child_id=blk_child,
                    event_type="web_usage",
                    subject=f"sub{idx}.site{idx:02d}.org",
                    duration_sec=idx * 30,
                    timestamp=day_ts,
                )
            )
        db.commit()

    r_mix = client.get(
        f"/api/v1/reports/children/{blk_child}/daily?target_date=2026-12-10",
        headers=h1,
    )
    assert r_mix.status_code == 200
    mix = r_mix.json()
    assert [a["subject"] for a in mix["top_apps"]] == ["game.exe"]
    assert mix["top_apps"][0]["total_seconds"] == 300
    assert mix["top_apps"][0]["event_count"] == 1
    assert mix["top_apps"][0]["blocked_count"] == 1

    top_doms = mix["top_domains"]
    assert len(top_doms) == 10
    assert top_doms[0]["subject"] == "example.com"
    assert top_doms[0]["total_minutes"] == 15.0
    assert top_doms[0]["event_count"] == 2
    assert top_doms[0]["blocked_count"] == 1
    assert top_doms[1]["subject"] == "other.net"
    assert top_doms[1]["total_minutes"] == 10.0
    dom_names = [d["subject"] for d in top_doms]
    assert len(set(dom_names)) == 10
    assert "blocked.net" not in dom_names

    csv_resp = client.get(
        f"/api/v1/export/children/{blk_child}/csv?target_date=2026-12-10",
        headers=h1,
    )
    assert csv_resp.status_code == 200
    csv_body = csv_resp.content.decode("utf-8-sig")
    assert "TOP_DOMAINS,example.com,15.0,2,1" in csv_body
    assert "a.example.com" not in csv_body
    assert "TOP_DOMAINS,blocked.net" not in csv_body

    pdf_resp = client.get(
        f"/api/v1/export/children/{blk_child}/pdf?target_date=2026-12-10",
        headers=h1,
    )
    assert pdf_resp.status_code == 200
    assert pdf_resp.content.startswith(b"%PDF-")

    # 3. Luồng LocalCache -> HeartbeatClient -> /events/batch (idempotent)
    sync_child, sync_dev, sync_dev_hdrs = _create_child_and_device(
        client, h1, "Bé Đồng Bộ", 11, "2" * 64
    )
    cache = LocalCache(tmp_path / "sync_usage.db")
    start = datetime(2026, 12, 12, 9, tzinfo=UTC).timestamp()
    elapsed = 0.0
    idle = 0.0
    service = AgentServiceCoordinator(
        data_dir=tmp_path,
        cache=cache,
        clock_guard=ClockGuard(
            monotonic_clock=lambda: elapsed, wall_clock=lambda: start + elapsed
        ),
        time_tracker=TimeTracker(
            idle_provider=lambda: idle, clock=lambda: elapsed
        ),
        mono_clock=lambda: elapsed,
    )
    pipe = NamedPipeClient(transport=service.pipe_server.handle_raw_message)
    monkeypatch.setattr(
        "agent.ipc.pipe_client.foreground_executable", lambda: "code.exe"
    )
    query = DNSRecord.question("lms.hcmus.edu.vn")
    reply = query.reply()
    reply.add_answer(RR(query.q.qname, QTYPE.A, rdata=A("192.0.2.1")))
    monkeypatch.setattr(
        service.dns_proxy, "forward_upstream", lambda *_: bytes(reply.pack())
    )
    service.dns_proxy.handle_packet(bytes(query.pack()))
    for elapsed in (599.5, 600.0):
        assert pipe.sync_user_state(0)["ok"]
        service.run_once()
    # Invalid names and stale tray samples must not appear in Top Apps.
    monkeypatch.setattr(
        "agent.ipc.pipe_client.foreground_executable", lambda: "bad/path.exe"
    )
    assert pipe.sync_user_state(0)["ok"]
    elapsed = 601.0
    service.run_once()
    monkeypatch.setattr(
        "agent.ipc.pipe_client.foreground_executable", lambda: "stale.exe"
    )
    assert pipe.sync_user_state(0)["ok"]
    elapsed = 900.0
    service.run_once()
    idle = 301.0
    elapsed = 1201.0
    service.run_once()
    peeked = cache.peek_pending_batch(limit=10)
    assert peeked is not None
    batch_key, batch_events = peeked

    cfg_mgr = AgentConfigManager(
        tmp_path / "sync_cfg.json",
        protect_fn=lambda b: b,
        unprotect_fn=lambda b: b,
        env={},
    )
    cfg_mgr.save(
        AgentConfig(
            server_url="https://testserver",
            device_id=sync_dev,
            access_token=sync_dev_hdrs["Authorization"].split(" ", 1)[1],
            refresh_token="ref_tok",
        )
    )

    def _bridge_post(url: str, **kwargs: Any) -> Any:
        return client.post(
            url.replace("https://testserver", ""),
            json=kwargs.get("json"),
            headers=kwargs.get("headers"),
        )

    hb = HeartbeatClient(
        cfg_mgr,
        cache,
        device_fingerprint="2" * 64,
        http_post=_bridge_post,
    )
    flushed = hb.flush_events()
    assert flushed.events_acked == len(batch_events)
    assert not flushed.stopped_on_error

    # Gửi lại cùng lô (idempotency_key) -> không được cộng trùng thời lượng
    replay = client.post(
        "/api/v1/events/batch",
        json={
            "idempotency_key": batch_key,
            "device_id": sync_dev,
            "events": batch_events,
        },
        headers=sync_dev_hdrs,
    )
    assert replay.status_code == 200
    assert replay.json()["deduplicated"] is True

    rep_day = client.get(
        f"/api/v1/reports/children/{sync_child}/daily?target_date=2026-12-12",
        headers=h1,
    ).json()
    rep_wk = client.get(
        f"/api/v1/reports/children/{sync_child}/weekly?target_date=2026-12-12",
        headers=h1,
    ).json()
    assert rep_day["total_active_seconds"] == 900
    assert rep_wk["total_active_seconds"] == 900
    assert rep_day["top_domains"][0]["subject"] == "hcmus.edu.vn"
    assert rep_day["top_domains"][0]["event_count"] == 1
    assert rep_day["top_domains"][0]["total_minutes"] == 0
    assert [item["subject"] for item in rep_day["top_apps"]] == ["code.exe"]
    assert rep_day["top_apps"][0]["total_seconds"] == 600
    export = client.get(
        f"/api/v1/export/children/{sync_child}/csv?target_date=2026-12-12",
        headers=h1,
    )
    assert "SUMMARY,total_active_minutes,15.0," in export.text


def test_tls_pinning_env_defaults_strict_peer_and_all_three_clients(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Kiểm thử giữ pin mặc định, fail-fast strict_peer & đủ 3 client TLS."""
    ca_pem, _leaf1_pem, _leaf1_key, ca_der, leaf1_der, ca_key, ca_cert = (
        _gen_ca_and_leaf(tmp_path, "envlab")
    )
    _, rogue_pem, rogue_key, _, _, _, _ = _gen_ca_and_leaf(tmp_path, "envrog")
    leaf2_cert, leaf2_key = _sign_leaf(ca_key, ca_cert, "envlab-leaf2")
    leaf2_pem = tmp_path / "envlab_leaf2.pem"
    leaf2_key_pem = tmp_path / "envlab_leaf2.key"
    leaf2_pem.write_bytes(leaf2_cert.public_bytes(serialization.Encoding.PEM))
    leaf2_key_pem.write_bytes(
        leaf2_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    ca_pin = compute_spki_sha256_pin(ca_der)
    leaf1_pin = compute_spki_sha256_pin(leaf1_der)

    # 1. Không đặt biến TLS hoặc chỉ đặt OGK_VERIFY_TLS=true -> giữ đủ 2 pin LE
    cfg_empty = resolve_default_tls_config(env={})
    assert cfg_empty.pinned_spki_sha256 == LETS_ENCRYPT_ROOT_SPKI_PINS
    assert (
        len(build_ssl_context(cfg_empty).get_ca_certs(binary_form=True)) == 2
    )

    cfg_verify_only = resolve_default_tls_config(
        env={"OGK_VERIFY_TLS": "true"}
    )
    assert cfg_verify_only.pinned_spki_sha256 == LETS_ENCRYPT_ROOT_SPKI_PINS
    assert cfg_verify_only.has_custom_tls is True
    assert (
        len(build_ssl_context(cfg_verify_only).get_ca_certs(binary_form=True))
        == 2
    )

    cfg_mode_default = resolve_default_tls_config(
        env={"OGK_TLS_PIN_MODE": "ca_or_peer"}
    )
    assert cfg_mode_default.pinned_spki_sha256 == LETS_ENCRYPT_ROOT_SPKI_PINS

    # 2. strict_peer thiếu pin -> báo lỗi ngay (fail-fast)
    with pytest.raises(CertificatePinningError, match="strict_peer"):
        resolve_default_tls_config(env={"OGK_TLS_PIN_MODE": "strict_peer"})
    with pytest.raises(CertificatePinningError, match="strict_peer"):
        resolve_default_tls_config(
            env={
                "OGK_CA_BUNDLE": str(ca_pem),
                "OGK_TLS_PIN_MODE": "strict_peer",
            }
        )
    with pytest.raises(CertificatePinningError, match="strict_peer"):
        TlsPinningConfig(verify_tls=True, pin_mode="strict_peer")

    # 3. pin_mode không hợp lệ -> ValueError
    with pytest.raises(ValueError, match="Unsupported OGK_TLS_PIN_MODE"):
        resolve_default_tls_config(env={"OGK_TLS_PIN_MODE": "unknown"})
    with pytest.raises(ValueError, match="Unsupported pin_mode"):
        TlsPinningConfig(pin_mode="unknown")  # type: ignore[arg-type]

    # 4. Local Lab CA qua env (không trộn Let's Encrypt pins)
    cfg_lab_only = resolve_default_tls_config(
        env={"OGK_CA_BUNDLE": str(ca_pem)}
    )
    assert cfg_lab_only.ca_bundle_path == str(ca_pem)
    assert cfg_lab_only.pinned_spki_sha256 == ()
    assert cfg_lab_only.has_custom_tls is True

    # 5. Kiểm tra đủ 3 client với env tối thiểu & strict_peer lỗi
    cfg_mgr = AgentConfigManager(
        tmp_path / "env_clients.json",
        protect_fn=lambda b: b,
        unprotect_fn=lambda b: b,
        env={},
    )
    cache = LocalCache(tmp_path / "env_clients.db")

    for k in (
        "OGK_CA_BUNDLE",
        "OGK_TLS_SPKI_PINS",
        "OGK_TLS_PIN_MODE",
        "OGK_VERIFY_TLS",
    ):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("OGK_VERIFY_TLS", "true")
    ec_min = EnrollClient(cfg_mgr)
    hb_min = HeartbeatClient(cfg_mgr, cache)
    ws_min = AgentWebSocketClient(cfg_mgr, lambda _m: {"status": "EXECUTED"})
    assert ec_min._tls_config.pinned_spki_sha256 == LETS_ENCRYPT_ROOT_SPKI_PINS
    assert hb_min._tls_config.pinned_spki_sha256 == LETS_ENCRYPT_ROOT_SPKI_PINS
    assert ws_min._tls_config.pinned_spki_sha256 == LETS_ENCRYPT_ROOT_SPKI_PINS

    monkeypatch.setenv("OGK_TLS_PIN_MODE", "strict_peer")
    with pytest.raises(CertificatePinningError):
        EnrollClient(cfg_mgr)
    with pytest.raises(CertificatePinningError):
        HeartbeatClient(cfg_mgr, cache)
    with pytest.raises(CertificatePinningError):
        AgentWebSocketClient(cfg_mgr, lambda _m: {"status": "EXECUTED"})

    # 6. Cả 3 client với Local Lab CA + thay mới cert cùng CA + pin sai
    monkeypatch.setenv("OGK_CA_BUNDLE", str(ca_pem))
    monkeypatch.setenv("OGK_TLS_SPKI_PINS", ca_pin)
    monkeypatch.setenv("OGK_TLS_PIN_MODE", "ca_or_peer")

    with _run_https_server(leaf2_pem, leaf2_key_pem) as renewed_url:
        cfg_mgr.save(AgentConfig(server_url=renewed_url))
        ec_ok = EnrollClient(cfg_mgr)
        assert ec_ok.pair("12345678", server_url=renewed_url).device_id == (
            "dev_tls_01"
        )
        hb_ok = HeartbeatClient(cfg_mgr, cache)
        assert hb_ok.check_health_and_sync_clock()[0] is True

        # strict_peer ghim leaf1 phải từ chối leaf2 trên cả Enroll & Heartbeat
        strict_cfg = TlsPinningConfig.for_local_lab_ca(
            str(ca_pem), pinned_spki_sha256=[leaf1_pin], pin_mode="strict_peer"
        )
        with pytest.raises(EnrollmentError):
            EnrollClient(cfg_mgr, tls_config=strict_cfg).pair(
                "12345678", server_url=renewed_url
            )
        assert (
            HeartbeatClient(
                cfg_mgr, cache, tls_config=strict_cfg
            ).check_health_and_sync_clock()[0]
            is False
        )

    # Rogue CA bị cả Heartbeat lẫn WSS từ chối
    with _run_https_server(rogue_pem, rogue_key) as rogue_url:
        cfg_mgr.save(AgentConfig(server_url=rogue_url))
        assert HeartbeatClient(cfg_mgr, cache).check_health_and_sync_clock()[
            0
        ] is False

    # WSS thật với leaf2 (gia hạn cùng CA) + CA pin -> kết nối thành công
    async def _exercise_wss_renewed_cert() -> None:
        import websockets

        srv_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv_ssl.load_cert_chain(str(leaf2_pem), str(leaf2_key_pem))

        async def _ws_echo(ws: Any) -> None:
            await ws.close()

        async with websockets.serve(
            _ws_echo, "127.0.0.1", 0, ssl=srv_ssl
        ) as srv:
            port = srv.sockets[0].getsockname()[1]
            url = f"wss://127.0.0.1:{port}/ws/commands"
            cfg_mgr.save(
                AgentConfig(
                    server_url=f"https://127.0.0.1:{port}",
                    device_id="dev_wss_renew",
                    access_token="tok_wss",
                )
            )
            ws_ca = AgentWebSocketClient(
                cfg_mgr, lambda _m: {"status": "EXECUTED"}
            )
            kw = ws_ca.build_connect_kwargs(cfg_mgr.load(), url)
            async with websockets.connect(url, **kw):
                pass

    asyncio.run(_exercise_wss_renewed_cert())
