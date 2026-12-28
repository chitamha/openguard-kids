"""
Kiểm thử gọn cho [Bước 1a]:
- TLS 1.2+ & Local Lab Self-Signed CA + Agent SPKI pinning
- Phân quyền 3 vai trò (parent, child-view, admin) chống IDOR + Cookie/CSRF
- API Yêu cầu NT3 (/api/v1/requests) + WebSocket push
- API Nhật ký Kiểm toán NT5 (/api/v1/audit)
"""

from __future__ import annotations

import asyncio
import json
import socket
import ssl
import threading
import uuid
import warnings
from pathlib import Path
from typing import Any

import pytest
import uvicorn
from fastapi import HTTPException, WebSocketDisconnect
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import create_engine, inspect, text

from agent.comm.tls_pinning import (
    CertificatePinningError,
    TlsPinningConfig,
    build_ssl_context,
    verify_ssl_object_spki,
)
from server.app.api.v1.auth import (
    ACCESS_COOKIE_NAME,
    CSRF_COOKIE_NAME,
    CSRF_HEADER_NAME,
    REFRESH_COOKIE_NAME,
    _resolve_user_from_payload,
    authorize_child_read_or_403,
    get_owned_child_or_403,
)
from server.app.api.v1.requests import ChildRequestCreateRequest
from server.app.api.v1.ws import manager
from server.app.core.config import ROOT_DIR, Settings
from server.app.core.security import create_access_token
from server.app.core.tls import (
    build_uvicorn_tls_kwargs,
    compute_cert_spki_pin,
    generate_local_lab_ca_bundle,
)
from server.app.core.tls import (
    main as tls_cli_main,
)
from server.app.db.session import (
    SessionLocal,
    ensure_child_requests_schema_migration,
    ensure_users_schema_migration,
)
from server.app.main import app
from server.app.models.device import Device
from server.app.models.user import User
from server.app.schemas.auth import RegisterRequest

client = TestClient(app)


def _uid_ip() -> str:
    n = uuid.uuid4().int
    return f"10.{(n >> 16) % 250 + 1}.{(n >> 8) % 250 + 1}.{n % 250 + 1}"


def _hdrs(token: str, *, fp: str | None = None) -> dict[str, str]:
    headers = {
        "Authorization": f"Bearer {token}",
        "X-Forwarded-For": _uid_ip(),
    }
    if fp is not None:
        headers["X-Device-Fingerprint"] = fp
    return headers


def _get(path: str, token: str, *, fp: str | None = None) -> Any:
    return client.get(path, headers=_hdrs(token, fp=fp))


def _post(
    path: str,
    token: str,
    body: dict[str, Any],
    *,
    fp: str | None = None,
) -> Any:
    return client.post(path, json=body, headers=_hdrs(token, fp=fp))


def _create_user_and_login(
    prefix: str,
    *,
    role: str = "parent",
    linked_child_id: int | None = None,
) -> tuple[dict[str, Any], str, str]:
    email = f"{prefix}_{uuid.uuid4().hex[:8]}@example.com"
    pwd = "StrongPassword#2026"
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": pwd,
            "full_name": f"User {prefix}",
        },
        headers={"X-Forwarded-For": _uid_ip()},
    )
    assert reg.status_code == 201
    if role != "parent" or linked_child_id is not None:
        with SessionLocal() as db:
            row = db.query(User).filter(User.email == email).first()
            assert row is not None
            row.role = role
            row.linked_child_id = linked_child_id
            db.commit()
    login = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": pwd},
        headers={"X-Forwarded-For": _uid_ip()},
    )
    assert login.status_code == 200
    return login.json()["user"], login.json()["access_token"], pwd


def _create_child(token: str, name: str = "Bé An") -> int:
    res = _post(
        "/api/v1/policy/children",
        token,
        {"name": name, "age": 10, "auto_seed_domains": False},
    )
    assert res.status_code == 201
    return int(res.json()["id"])


def _pair_device(parent_token: str, child_id: int) -> dict[str, Any]:
    pin = _post(
        "/api/v1/enroll/pin",
        parent_token,
        {"child_id": child_id, "device_name": "WIN11-PC"},
    ).json()["pin_code"]
    fp = uuid.uuid4().hex + uuid.uuid4().hex
    res = client.post(
        "/api/v1/enroll/pair",
        json={
            "pin_code": pin,
            "device_fingerprint": fp,
            "hostname": "WIN11-PC",
            "os_version": "Windows 11",
        },
        headers={"X-Forwarded-For": _uid_ip()},
    ).json()
    res["fingerprint"] = fp
    return res


def test_tls_config_local_ca_and_live_https(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = Settings.model_validate(
        {
            "SSL_CERTFILE": "  ",
            "SSL_KEYFILE": " /tmp/k.pem ",
            "TLS_MIN_VERSION": "tlsv1.3",
        }
    )
    assert cfg.SSL_CERTFILE is None and cfg.SSL_KEYFILE == "/tmp/k.pem"
    cfg12 = Settings.model_validate({"TLS_MIN_VERSION": "1.2"})
    assert cfg12.TLS_MIN_VERSION == "TLSv1.2"
    with pytest.raises(ValidationError):
        Settings.model_validate({"TLS_MIN_VERSION": "TLSv1.0"})

    with pytest.raises(ValueError):
        generate_local_lab_ca_bundle(tmp_path / "empty", san_hosts=["", " "])

    rc = tls_cli_main(
        [
            "--out-dir",
            str(tmp_path / "certs"),
            "--san",
            "127.0.0.1",
            "--san",
            "localhost",
        ]
    )
    assert rc == 0
    info = json.loads(capsys.readouterr().out)
    ca_der = ssl.PEM_cert_to_DER_cert(
        Path(info["ca_cert_path"]).read_text(encoding="utf-8")
    )
    assert compute_cert_spki_pin(ca_der) == info["ca_spki_pin"]

    empty_tls = Settings(SSL_CERTFILE=None, SSL_KEYFILE=None)
    assert build_uvicorn_tls_kwargs(empty_tls) == {}
    with pytest.raises(ValueError):
        build_uvicorn_tls_kwargs(
            Settings(SSL_CERTFILE=info["fullchain_path"], SSL_KEYFILE=None)
        )
    with pytest.raises(FileNotFoundError):
        build_uvicorn_tls_kwargs(
            Settings(
                SSL_CERTFILE=str(tmp_path / "missing.pem"),
                SSL_KEYFILE=info["server_key_path"],
            )
        )

    tls_kwargs = build_uvicorn_tls_kwargs(
        Settings(
            SSL_CERTFILE=info["fullchain_path"],
            SSL_KEYFILE=info["server_key_path"],
            SSL_CA_CERTS=info["ca_cert_path"],
        )
    )
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(16)
    port = sock.getsockname()[1]
    srv = uvicorn.Server(
        uvicorn.Config(
            app, host="127.0.0.1", port=port, log_level="warning", **tls_kwargs
        )
    )
    thread = threading.Thread(
        target=srv.run, kwargs={"sockets": [sock]}, daemon=True
    )
    thread.start()
    try:
        pin_cfg = TlsPinningConfig.for_local_lab_ca(
            ca_bundle_path=info["ca_cert_path"],
            pinned_spki_sha256=(info["ca_spki_pin"],),
        )
        ctx = build_ssl_context(pin_cfg)
        addr = ("127.0.0.1", port)
        with (
            socket.create_connection(addr, timeout=5.0) as tcp,
            ctx.wrap_socket(tcp, server_hostname="localhost") as tls_s,
        ):
            assert (
                verify_ssl_object_spki(tls_s, [info["leaf_spki_pin"]])
                == info["leaf_spki_pin"]
            )
            tls_s.sendall(
                f"GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                "Connection: close\r\n\r\n".encode("ascii")
            )
            raw = b""
            while chunk := tls_s.recv(4096):
                raw += chunk
        text_resp = raw.decode("utf-8", errors="replace").lower()
        assert "200 ok" in text_resp
        assert "strict-transport-security:" in text_resp
        assert "x-content-type-options: nosniff" in text_resp

        bad_ctx = build_ssl_context(
            TlsPinningConfig.for_local_lab_ca(
                ca_bundle_path=info["ca_cert_path"],
                pinned_spki_sha256=(
                    "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                ),
                pin_mode="strict_peer",
            )
        )
        with (
            pytest.raises(CertificatePinningError),
            socket.create_connection(addr, timeout=2.0) as tcp_bad,
        ):
            bad_ctx.wrap_socket(tcp_bad, server_hostname="localhost")

        tls11 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls11.check_hostname = False
        tls11.verify_mode = ssl.CERT_NONE
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            tls11.maximum_version = ssl.TLSVersion.TLSv1_1
        with (
            pytest.raises(ssl.SSLError),
            socket.create_connection(addr, timeout=2.0) as tcp_old,
        ):
            tls11.wrap_socket(tcp_old, server_hostname="localhost")

        strict_ctx = ssl.create_default_context(cafile=info["ca_cert_path"])
        strict_ctx.verify_flags |= ssl.VERIFY_X509_STRICT
        with (
            socket.create_connection(addr, timeout=5.0) as tcp_strict,
            strict_ctx.wrap_socket(
                tcp_strict, server_hostname="localhost"
            ) as s_strict,
        ):
            s_strict.sendall(
                f"GET /health HTTP/1.1\r\nHost: localhost:{port}\r\n"
                "Connection: close\r\n\r\n".encode("ascii")
            )
            assert b"200 OK" in s_strict.recv(1024)
    finally:
        srv.should_exit = True
        thread.join(timeout=5.0)

    tls13_kwargs = build_uvicorn_tls_kwargs(
        Settings(
            SSL_CERTFILE=info["fullchain_path"],
            SSL_KEYFILE=info["server_key_path"],
            SSL_CA_CERTS=info["ca_cert_path"],
            TLS_MIN_VERSION="TLSv1.3",
        )
    )
    sock13 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock13.bind(("127.0.0.1", 0))
    sock13.listen(16)
    port13 = sock13.getsockname()[1]
    srv13 = uvicorn.Server(
        uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port13,
            log_level="warning",
            **tls13_kwargs,
        )
    )
    thread13 = threading.Thread(
        target=srv13.run, kwargs={"sockets": [sock13]}, daemon=True
    )
    thread13.start()
    try:
        addr13 = ("127.0.0.1", port13)
        only12 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        only12.check_hostname = False
        only12.verify_mode = ssl.CERT_NONE
        only12.minimum_version = ssl.TLSVersion.TLSv1_2
        only12.maximum_version = ssl.TLSVersion.TLSv1_2
        with (
            pytest.raises(ssl.SSLError),
            socket.create_connection(addr13, timeout=2.0) as tcp_12,
        ):
            only12.wrap_socket(tcp_12, server_hostname="localhost")

        strict13 = ssl.create_default_context(cafile=info["ca_cert_path"])
        strict13.verify_flags |= ssl.VERIFY_X509_STRICT
        with (
            socket.create_connection(addr13, timeout=5.0) as tcp_ok13,
            strict13.wrap_socket(
                tcp_ok13, server_hostname="localhost"
            ) as s_ok13,
        ):
            assert s_ok13.version() == "TLSv1.3"
    finally:
        srv13.should_exit = True
        thread13.join(timeout=5.0)


def test_migration_rbac_cookie_csrf_and_routers() -> None:
    eng = create_engine("sqlite:///:memory:")
    ensure_users_schema_migration(eng)
    ensure_child_requests_schema_migration(eng)
    with eng.begin() as conn:
        conn.execute(
            text(
                "CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, "
                "password_hash TEXT, full_name TEXT, role TEXT, "
                "created_at DATETIME)"
            )
        )
        conn.execute(
            text(
                "CREATE TABLE child_requests (id INTEGER PRIMARY KEY, "
                "child_id INTEGER, request_type TEXT, reason TEXT, "
                "requested_minutes INTEGER, target_subject TEXT, "
                "status TEXT, parent_response TEXT, created_at DATETIME, "
                "resolved_at DATETIME)"
            )
        )
    ensure_users_schema_migration(eng)
    ensure_child_requests_schema_migration(eng)
    assert "linked_child_id" in {
        c["name"] for c in inspect(eng).get_columns("users")
    }
    assert "granted_minutes" in {
        c["name"] for c in inspect(eng).get_columns("child_requests")
    }
    ensure_users_schema_migration(eng)
    ensure_child_requests_schema_migration(eng)
    eng.dispose()

    with pytest.raises(ValidationError):
        RegisterRequest(
            email=123,  # type: ignore[arg-type]
            password="StrongPassword#2026",
            full_name="   ",
        )

    p_a, tok_a, _ = _create_user_and_login("pa")
    _, tok_b, _ = _create_user_and_login("pb")
    adm_user, tok_adm, _ = _create_user_and_login("adm", role="admin")
    cid_a = _create_child(tok_a, "Child A")
    cid_b = _create_child(tok_b, "Child B")
    dev_a = _pair_device(tok_a, cid_a)
    cv_user, tok_cv, cv_pwd = _create_user_and_login(
        "cv", role="child-view", linked_child_id=cid_a
    )
    _, tok_cv_none, _ = _create_user_and_login("cv0", role="child-view")

    rule_a_res = _post(
        "/api/v1/domains",
        tok_a,
        {
            "child_id": cid_a,
            "domain": f"read-a-{uuid.uuid4().hex[:6]}.example",
            "category": "education",
            "access_mode": "allow",
        },
    )
    assert rule_a_res.status_code == 201
    rule_a_id = int(rule_a_res.json()["id"])
    rule_b_res = _post(
        "/api/v1/domains",
        tok_b,
        {
            "child_id": cid_b,
            "domain": f"read-b-{uuid.uuid4().hex[:6]}.example",
            "category": "social_media",
            "access_mode": "block",
        },
    )
    assert rule_b_res.status_code == 201
    rule_b_id = int(rule_b_res.json()["id"])

    # Cookie HttpOnly/SameSite/Secure + CSRF check
    c_client = TestClient(app, base_url="https://testserver")
    c_login = c_client.post(
        "/api/v1/auth/login",
        json={"email": cv_user["email"], "password": cv_pwd},
        headers={"X-Forwarded-For": _uid_ip()},
    )
    cookies_raw = "\n".join(c_login.headers.get_list("set-cookie")).lower()
    for flag in (
        ACCESS_COOKIE_NAME,
        REFRESH_COOKIE_NAME,
        CSRF_COOKIE_NAME,
        "httponly",
        "samesite=lax",
        "secure",
    ):
        assert flag in cookies_raw
    req_body = {"request_type": "more_time", "requested_minutes": 10}
    assert c_client.post("/api/v1/requests", json=req_body).status_code == 403
    csrf_tok = c_client.cookies.get(CSRF_COOKIE_NAME) or ""
    ok_csrf = c_client.post(
        "/api/v1/requests",
        json=req_body,
        headers={CSRF_HEADER_NAME: csrf_tok},
    )
    assert ok_csrf.status_code == 201

    # Token edge cases & helper coverage
    assert _get("/api/v1/auth/me", tok_cv).json()["role"] == "child-view"
    bad_tok = create_access_token(p_a["id"], extra_claims={"role": "bogus"})
    stale_tok = create_access_token(p_a["id"], extra_claims={"role": "admin"})
    assert _get("/api/v1/auth/me", bad_tok).status_code == 401
    assert _get("/api/v1/auth/me", stale_tok).status_code == 401

    with SessionLocal() as db:
        assert get_owned_child_or_403(db, cid_a, int(p_a["id"])).id == cid_a
        adm_orm = db.query(User).filter(User.id == adm_user["id"]).first()
        cv_orm = db.query(User).filter(User.id == cv_user["id"]).first()
        assert adm_orm is not None and cv_orm is not None
        assert get_owned_child_or_403(db, cid_a, adm_orm).id == cid_a
        for bad_actor in (
            cv_orm,
            int(cv_user["id"]),
            999999,
            User(
                email="guest@example.com",
                password_hash="h",
                full_name="Guest",
                role="guest",
            ),
        ):
            with pytest.raises(HTTPException) as exc_owned:
                get_owned_child_or_403(db, cid_a, bad_actor)
            assert exc_owned.value.status_code == 403
        with pytest.raises(HTTPException):
            get_owned_child_or_403(db, 999999, int(p_a["id"]))
        with pytest.raises(HTTPException):
            authorize_child_read_or_403(db, cid_a, (None, None))
        ghost_dev = Device(
            device_id="dev_ghost_step1a",
            child_id=999999,
            fingerprint_hash="0" * 64,
        )
        with pytest.raises(HTTPException):
            authorize_child_read_or_403(db, 999999, (None, ghost_dev))
        bad_u = User(
            email=f"bad_{uuid.uuid4().hex[:8]}@example.com",
            password_hash="h",
            full_name="Bad",
            role="invalid",
        )
        db.add(bad_u)
        db.commit()
        with pytest.raises(HTTPException):
            _resolve_user_from_payload(db, {"sub": str(bad_u.id)})

    # 3-role RBAC across policy, domains, enroll, reports & ws
    assert (
        _get(f"/api/v1/policy/current?child_id={cid_a}", tok_cv).status_code
        == 200
    )
    assert _get("/api/v1/policy/current", tok_cv).status_code == 200
    assert _get("/api/v1/policy/current", tok_cv_none).status_code == 403
    assert [
        c["id"] for c in _get("/api/v1/policy/children", tok_cv).json()
    ] == [cid_a]
    assert _get("/api/v1/policy/children", tok_cv_none).json() == []
    assert (
        _get(f"/api/v1/policy/children/{cid_a}", tok_cv).status_code == 200
    )
    assert (
        _get(f"/api/v1/policy/children/{cid_b}", tok_cv).status_code == 403
    )
    assert _get(f"/api/v1/policy/{cid_a}", tok_cv).status_code == 200
    assert _get(f"/api/v1/policy/{cid_b}", tok_cv).status_code == 403
    assert (
        _get(f"/api/v1/domains?child_id={cid_a}", tok_cv).status_code == 200
    )
    assert _get("/api/v1/domains", tok_cv).status_code == 200
    assert (
        _get(
            f"/api/v1/domains/categories?child_id={cid_a}", tok_cv
        ).status_code
        == 200
    )
    assert _get(f"/api/v1/domains/{rule_a_id}", tok_cv).status_code == 200
    assert _get(f"/api/v1/domains/{rule_b_id}", tok_cv).status_code == 403
    assert (
        _get(f"/api/v1/domains?child_id={cid_b}", tok_cv).status_code == 403
    )
    assert _get("/api/v1/domains", tok_cv_none).json() == []
    assert (
        _get("/api/v1/domains/categories", tok_cv_none).json()["total_rules"]
        == 0
    )
    assert (
        _get(f"/api/v1/domains/{rule_a_id}", tok_cv_none).status_code == 403
    )
    assert _get("/api/v1/enroll/devices", tok_cv).status_code == 403
    assert (
        _get(f"/api/v1/export/children/{cid_a}/csv", tok_cv).status_code == 403
    )
    assert (
        _get(f"/api/v1/policy/current?child_id={cid_b}", tok_cv).status_code
        == 403
    )
    assert (
        _get(
            f"/api/v1/policy/current?child_id={cid_a}", tok_cv_none
        ).status_code
        == 403
    )
    assert (
        _get(f"/api/v1/reports/children/{cid_a}", tok_cv).status_code == 200
    )
    assert (
        _get(f"/api/v1/reports/children/{cid_b}", tok_adm).status_code == 200
    )
    pol_put = client.put(
        f"/api/v1/policy/{cid_a}", json={}, headers=_hdrs(tok_cv)
    )
    assert pol_put.status_code == 403
    adm_put = client.put(
        f"/api/v1/policy/{cid_b}",
        json={"daily_limit_minutes": 140},
        headers=_hdrs(tok_adm),
    )
    assert adm_put.status_code == 200

    # Admin full visibility & preserving real parent ownership
    adm_children = {
        c["id"] for c in _get("/api/v1/policy/children", tok_adm).json()
    }
    assert {cid_a, cid_b} <= adm_children
    assert _get("/api/v1/domains", tok_adm).status_code == 200
    assert (
        _get("/api/v1/domains/categories", tok_adm).json()["total_rules"] >= 2
    )
    assert _get(f"/api/v1/domains/{rule_a_id}", tok_adm).status_code == 200
    adm_dom = _post(
        "/api/v1/domains",
        tok_adm,
        {
            "child_id": cid_a,
            "domain": f"adm-owned-{uuid.uuid4().hex[:6]}.example",
            "category": "education",
            "access_mode": "allow",
        },
    )
    assert adm_dom.status_code == 201
    adm_dom_id = int(adm_dom.json()["id"])
    parent_upd_adm = client.put(
        f"/api/v1/domains/{adm_dom_id}",
        json={"notes": "Parent can manage"},
        headers=_hdrs(tok_a),
    )
    assert parent_upd_adm.status_code == 200
    assert (
        client.delete(
            f"/api/v1/domains/{adm_dom_id}", headers=_hdrs(tok_adm)
        ).status_code
        == 200
    )
    adm_seed = _post(f"/api/v1/domains/seed?child_id={cid_b}", tok_adm, {})
    assert adm_seed.status_code == 200
    assert adm_seed.json()["inserted"] >= 200
    b_rules = _get(f"/api/v1/domains?child_id={cid_b}", tok_b).json()
    non_nt6_b = next(r for r in b_rules if not r["is_nt6_protected"])
    assert (
        client.put(
            f"/api/v1/domains/{non_nt6_b['id']}",
            json={"notes": "Parent B owns seeded rule"},
            headers=_hdrs(tok_b),
        ).status_code
        == 200
    )
    adm_devs = {
        d["device_id"] for d in _get("/api/v1/enroll/devices", tok_adm).json()
    }
    assert dev_a["device_id"] in adm_devs

    dev_id = dev_a["device_id"]
    ws_url = f"/ws/commands?client_type=dashboard&device_id={dev_id}"
    with pytest.raises(WebSocketDisconnect) as denied:
        client.websocket_connect(
            ws_url, headers={"Authorization": f"Bearer {tok_cv}"}
        ).__enter__()
    assert denied.value.code == 1008
    with client.websocket_connect(
        ws_url, headers={"Authorization": f"Bearer {tok_adm}"}
    ) as adm_ws:
        adm_ws.send_text(json.dumps({"action": "LOCK_NOW", "params": {}}))
        assert json.loads(adm_ws.receive_text())["type"] == "DISPATCH_RESULT"

    assert (
        client.delete(
            f"/api/v1/enroll/devices/{dev_id}", headers=_hdrs(tok_adm)
        ).status_code
        == 200
    )
    del_c = client.delete(
        f"/api/v1/policy/children/{cid_a}", headers=_hdrs(tok_a)
    )
    assert del_c.status_code == 200
    assert (
        _get(f"/api/v1/policy/current?child_id={cid_a}", tok_cv).status_code
        == 403
    )
    assert _get("/api/v1/audit", tok_cv).json() == {
        "total": 0,
        "limit": 50,
        "offset": 0,
        "items": [],
    }


def test_requests_nt3_and_audit_nt5() -> None:
    p_a, tok_a, _ = _create_user_and_login("ra")
    _, tok_b, _ = _create_user_and_login("rb")
    p_zero, tok_zero, _ = _create_user_and_login("rz")
    _, tok_adm, _ = _create_user_and_login("radm", role="admin")
    cid_a = _create_child(tok_a, "Req Child A")
    cid_b = _create_child(tok_b, "Req Child B")
    dev_a = _pair_device(tok_a, cid_a)
    _, tok_cv, _ = _create_user_and_login(
        "rcv", role="child-view", linked_child_id=cid_a
    )
    _, tok_cv_none, _ = _create_user_and_login("rcv0", role="child-view")

    _post(
        "/api/v1/domains",
        tok_a,
        {
            "child_id": cid_a,
            "domain": "khanacademy.org",
            "category": "education",
        },
    )

    for bad in (
        {
            "request_type": "more_time",
            "requested_minutes": 10,
            "url": "http://x",
        },
        {"request_type": "more_time", "requested_minutes": 0},
        {
            "request_type": "more_time",
            "requested_minutes": 5,
            "target_subject": "a/b",
        },
        {
            "request_type": "unblock",
            "requested_minutes": 5,
            "target_subject": "a.com",
        },
        {"request_type": "unblock", "target_subject": ""},
        {"request_type": "unblock", "target_subject": "<script>"},
    ):
        with pytest.raises(ValidationError):
            ChildRequestCreateRequest(**bad)
    cleaned_req = ChildRequestCreateRequest(
        request_type="more_time",
        requested_minutes=15,
        target_subject=" Game.EXE ",
        reason=" Cần làm bài ",
    )
    assert cleaned_req.target_subject == "game.exe"

    schema = client.get("/openapi.json")
    assert schema.status_code == 200
    request_schema = schema.json()["paths"]["/api/v1/requests"]["post"]
    assert request_schema["requestBody"]["required"] is True
    assert (
        request_schema["requestBody"]["content"]["application/json"]
        ["schema"]["$ref"].endswith("/ChildRequestCreateRequest")
    )

    no_cid = _post(
        "/api/v1/requests",
        tok_a,
        {"request_type": "more_time", "requested_minutes": 15},
    )
    assert no_cid.status_code == 400

    dev_tok = dev_a["access_token"]
    dev_fp = dev_a["fingerprint"]
    dev_id = dev_a["device_id"]
    ws_dash = f"/ws/commands?client_type=dashboard&device_id={dev_id}"
    ws_agt = f"/ws/commands?client_type=agent&device_id={dev_id}"
    with (
        client.websocket_connect(
            ws_dash, headers={"Authorization": f"Bearer {tok_a}"}
        ) as p_ws,
        client.websocket_connect(
            ws_agt,
            headers={
                "Authorization": f"Bearer {dev_tok}",
                "X-Device-Fingerprint": dev_fp,
            },
        ) as a_ws,
    ):
        mt_created = _post(
            "/api/v1/requests",
            dev_tok,
            {"request_type": "more_time", "requested_minutes": 20},
            fp=dev_fp,
        ).json()
        assert mt_created["granted_minutes"] is None
        mt_id = mt_created["id"]
        created_msg = json.loads(p_ws.receive_text())
        assert created_msg["type"] == "CHILD_REQUEST_CREATED"

        res_mt = _post(
            f"/api/v1/requests/{mt_id}/resolve",
            tok_a,
            {"decision": "approved", "granted_minutes": 25},
        )
        assert res_mt.status_code == 200
        assert res_mt.json()["granted_minutes"] == 25
        assert json.loads(a_ws.receive_text())["action"] == "GRANT_TIME"
        resp_a = json.loads(a_ws.receive_text())
        resp_p = json.loads(p_ws.receive_text())
        assert resp_a["type"] == "CHILD_REQUEST_RESPONSE"
        assert resp_p["type"] == "CHILD_REQUEST_RESPONSE"

        dup_res = _post(
            f"/api/v1/requests/{mt_id}/resolve",
            tok_a,
            {"decision": "rejected"},
        )
        assert dup_res.status_code == 409

        for subj in ("khanacademy.org", "111.vn", "paint.exe"):
            rid = _post(
                "/api/v1/requests",
                dev_tok,
                {"request_type": "unblock", "target_subject": subj},
                fp=dev_fp,
            ).json()["id"]
            _ = p_ws.receive_text()
            dec = "rejected" if subj == "paint.exe" else "approved"
            r_ub = _post(
                f"/api/v1/requests/{rid}/resolve",
                tok_a,
                {"status": dec, "parent_response": "OK"},
            )
            assert r_ub.status_code == 200
            assert r_ub.json()["granted_minutes"] == 0
            if dec == "approved":
                sync_msg = json.loads(a_ws.receive_text())
                assert sync_msg["action"] == "SYNC_POLICY"
            _ = a_ws.receive_text()
            _ = p_ws.receive_text()

        # Approve binary app request (non-domain branch)
        bin_id = _post(
            "/api/v1/requests",
            dev_tok,
            {"request_type": "unblock", "target_subject": "calc.exe"},
            fp=dev_fp,
        ).json()["id"]
        _ = p_ws.receive_text()
        ok_bin = _post(
            f"/api/v1/requests/{bin_id}/resolve",
            tok_a,
            {"decision": "approved"},
        )
        assert ok_bin.status_code == 200
        _ = a_ws.receive_text()
        _ = p_ws.receive_text()

    rb_id = _post(
        "/api/v1/requests",
        tok_b,
        {
            "child_id": cid_b,
            "request_type": "more_time",
            "requested_minutes": 5,
        },
    ).json()["id"]
    r_404 = _post(
        "/api/v1/requests/999999/resolve", tok_a, {"decision": "approved"}
    )
    r_403 = _post(
        f"/api/v1/requests/{rb_id}/resolve", tok_a, {"decision": "approved"}
    )
    assert r_404.status_code == 404 and r_403.status_code == 403

    q_ok = _get(f"/api/v1/requests?child_id={cid_a}&status=approved", tok_a)
    assert q_ok.status_code == 200
    mt_item = next(
        x for x in q_ok.json()["items"] if x["request_type"] == "more_time"
    )
    assert mt_item["granted_minutes"] == 25
    assert _get("/api/v1/requests?status=invalid", tok_a).status_code == 422
    assert _get("/api/v1/requests", dev_tok, fp=dev_fp).json()["total"] >= 4
    assert _get("/api/v1/requests", tok_cv).json()["total"] >= 4
    assert _get("/api/v1/requests", tok_cv_none).json() == {
        "total": 0,
        "limit": 50,
        "offset": 0,
        "items": [],
    }
    assert _get("/api/v1/requests", tok_adm).json()["total"] >= 5

    class _BrokenWS:
        async def send_text(self, _t: str) -> None:
            raise RuntimeError("closed")

    async def _check_ws() -> None:
        assert await manager.send_to_device("offline_dev", {"x": 1}) is False
        broken: Any = [_BrokenWS()]
        manager.active_agents["bad_dev"] = broken
        assert await manager.send_to_device("bad_dev", {"x": 1}) is False

    asyncio.run(_check_ws())

    z_items = _get("/api/v1/audit", tok_zero).json()["items"]
    assert all(x["actor_id"] == p_zero["id"] for x in z_items)
    aud_f = _get(
        f"/api/v1/audit?child_id={cid_a}&action=CREATE_CHILD_REQUEST", tok_a
    )
    assert aud_f.json()["total"] >= 4
    assert _get(f"/api/v1/audit?child_id={cid_b}", tok_a).status_code == 403
    dev_idor = _get(
        f"/api/v1/audit?child_id={cid_b}", dev_tok, fp=dev_fp
    )
    assert dev_idor.status_code == 403
    assert _get("/api/v1/audit", tok_a).json()["total"] >= 4
    dev_aud = _get("/api/v1/audit", dev_tok, fp=dev_fp).json()["items"]
    cv_aud = _get("/api/v1/audit", tok_cv).json()["items"]
    assert all(x["target_child_id"] == cid_a for x in dev_aud)
    assert all(x["target_child_id"] == cid_a for x in cv_aud)
    assert _get("/api/v1/audit", tok_cv_none).json() == {
        "total": 0,
        "limit": 50,
        "offset": 0,
        "items": [],
    }
    adm_tot = _get("/api/v1/audit", tok_adm).json()["total"]
    assert adm_tot > len(z_items) and p_a["id"] != p_zero["id"]

    # Duyệt gỡ chặn subdomain / wildcard khi tên miền cha bị chặn -> whitelist
    blk_parent = _post(
        "/api/v1/domains",
        tok_a,
        {
            "child_id": cid_a,
            "domain": "tiktok-test.example",
            "category": "social_media",
            "access_mode": "block",
        },
    )
    assert blk_parent.status_code == 201
    with client.websocket_connect(
        ws_dash, headers={"Authorization": f"Bearer {tok_adm}"}
    ) as adm_ws:
        for sub_dom in (
            "www.tiktok-test.example",
            "*.cdn.tiktok-test.example",
        ):
            sub_req = _post(
                "/api/v1/requests",
                dev_tok,
                {"request_type": "unblock", "target_subject": sub_dom},
                fp=dev_fp,
            )
            assert sub_req.status_code == 201
            adm_ev = json.loads(adm_ws.receive_text())
            assert adm_ev["type"] == "CHILD_REQUEST_CREATED"
            res_sub = _post(
                f"/api/v1/requests/{sub_req.json()['id']}/resolve",
                tok_a,
                {"decision": "approved"},
            )
            assert res_sub.status_code == 200
            adm_resp = json.loads(adm_ws.receive_text())
            assert adm_resp["type"] == "CHILD_REQUEST_RESPONSE"

    a_domains = {
        r["domain"]: r
        for r in _get(f"/api/v1/domains?child_id={cid_a}", tok_a).json()
    }
    assert a_domains["tiktok-test.example"]["access_mode"] == "block"
    assert a_domains["www.tiktok-test.example"]["access_mode"] == "whitelist"
    assert a_domains["www.tiktok-test.example"]["is_whitelist"] is True
    assert (
        a_domains["*.cdn.tiktok-test.example"]["access_mode"] == "whitelist"
    )

    nginx_conf = (ROOT_DIR / "deploy/nginx/openguard.conf").read_text(
        encoding="utf-8"
    )
    caddy_conf = (ROOT_DIR / "deploy/caddy/Caddyfile").read_text(
        encoding="utf-8"
    )
    api_specs = (ROOT_DIR / "docs/API_SPECS.md").read_text(encoding="utf-8")
    assert "proxy_hide_header X-Frame-Options;" in nginx_conf
    assert 'X-Frame-Options "DENY"' in nginx_conf
    assert 'X-Frame-Options "DENY"' in caddy_conf
    assert "FORBIDDEN_AUDIT_LOG" not in api_specs
