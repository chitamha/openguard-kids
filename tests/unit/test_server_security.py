"""
Unit Tests cho bảo mật máy chủ OpenGuard Kids (02/12/2026 - TV3 Tâm):
- Chuẩn hóa cấu hình .env Cloud VPS vs Local HTTP & CORS & X-Forwarded-For
- Ký và kiểm chứng toàn vẹn HMAC-SHA256
- Luồng ghép đôi mã PIN 8 số (/enroll), kiểm định device_fingerprint & JWT
- Chính sách ký số (/policy), nén/giải nén ma trận 7x48 (336-bit),
  tăng policy_version, ghi audit_logs NT5, đẩy SYNC_POLICY qua WebSocket
- Kiểm thử chống IDOR ở tầng DB giữa các phụ huynh và thiết bị
"""

import json
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import create_engine
from sqlalchemy import event as sa_event
from sqlalchemy.orm import Session, sessionmaker

from agent.core.schedule_matrix import ScheduleMatrix
from agent.storage.local_cache import LocalCache
from server.app.api.v1 import enroll as enroll_module
from server.app.api.v1.auth import login_rate_limiter
from server.app.api.v1.enroll import EnrollmentPinStore, enrollment_pin_store
from server.app.core.config import Settings, settings
from server.app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    derive_child_hmac_secret,
    extract_client_ip,
    normalize_sha256_hex,
    sign_hmac_sha256,
    verify_hmac_sha256,
)
from server.app.db.base import Base
from server.app.db.session import get_db, set_sqlite_pragma
from server.app.main import app
from server.app.models.audit_log import AuditLog
from server.app.models.child import Child
from server.app.models.device import Device
from server.app.models.domain_rule import DomainRule
from server.app.models.policy import Policy
from server.app.schemas.policy import (
    BLOCKS_PER_DAY,
    DAYS_PER_WEEK,
    ChildCreateRequest,
    ChildUpdateRequest,
    PolicyUpdateRequest,
    build_policy_signing_payload,
    compress_schedule_matrix,
    decompress_schedule_matrix,
    normalize_schedule_bitstring,
)

FP_A = "a1" * 32
FP_B = "b2" * 32
APP_HASH_1 = "c3" * 32
APP_HASH_2 = "d4" * 32


@pytest.fixture
def sec_env(
    tmp_path: Path,
) -> Iterator[tuple[TestClient, sessionmaker[Session]]]:
    """Tạo CSDL SQLite WAL cô lập và TestClient HTTPS cho từng test case."""
    db_file = tmp_path / "security_test.db"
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


def _register_parent_headers(
    client: TestClient, email: str, full_name: str = "Parent"
) -> tuple[int, dict[str, str]]:
    reg_res = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": "StrongPassword123!",
            "full_name": full_name,
        },
        headers={"X-Forwarded-For": "203.0.113.10"},
    )
    assert reg_res.status_code == 201
    login_res = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "StrongPassword123!"},
        headers={"X-Forwarded-For": "203.0.113.10"},
    )
    assert login_res.status_code == 200
    token = login_res.json()["access_token"]
    parent_id = reg_res.json()["id"]
    return parent_id, {"Authorization": f"Bearer {token}"}


def _create_child(
    client: TestClient,
    headers: dict[str, str],
    name: str = "Be An",
    age: int = 11,
) -> int:
    res = client.post(
        "/api/v1/policy/children",
        json={"name": name, "age": age},
        headers=headers,
    )
    assert res.status_code == 201
    return int(res.json()["id"])


def _build_settings(**kwargs: Any) -> Settings:
    return Settings(**kwargs)


def test_env_config_vps_vs_local_and_cors_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Kiểm tra đọc .env cho VPS/Local, validate CORS và COOKIE_SECURE."""
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                "OGK_HOST=0.0.0.0",
                "OGK_PORT=9443",
                "OGK_SECRET_KEY=production_super_secret_key_2026_ogk",
                "OGK_CORS_ORIGINS=https://ogk.example.com/,https://adm.ogk.vn",
                "OGK_COOKIE_SECURE=false",
                "OGK_DB_PATH=" + str(tmp_path / "custom.db"),
            ]
        ),
        encoding="utf-8",
    )
    loaded = _build_settings(_env_file=env_file)
    assert loaded.HOST == "0.0.0.0"
    assert loaded.PORT == 9443
    assert loaded.SECRET_KEY == "production_super_secret_key_2026_ogk"
    assert loaded.CORS_ORIGINS == [
        "https://ogk.example.com",
        "https://adm.ogk.vn",
    ]
    assert loaded.COOKIE_SECURE is False
    assert loaded.SQLALCHEMY_DATABASE_URL.endswith("custom.db")

    json_cors = _build_settings(
        _env_file=None,
        CORS_ORIGINS='["https://dash.ogk.vn/"]',
    )
    assert json_cors.CORS_ORIGINS == ["https://dash.ogk.vn"]

    list_cors = _build_settings(
        _env_file=None,
        CORS_ORIGINS=["https://dash.ogk.vn/"],
    )
    assert list_cors.CORS_ORIGINS == ["https://dash.ogk.vn"]

    empty_cors = _build_settings(_env_file=None, CORS_ORIGINS="   ")
    assert empty_cors.CORS_ORIGINS == []

    monkeypatch.setenv("OGK_CORS_ORIGINS", "*")
    with pytest.raises(ValidationError, match="Wildcard"):
        _build_settings(_env_file=None)
    monkeypatch.delenv("OGK_CORS_ORIGINS", raising=False)

    with pytest.raises(ValidationError, match="must be a list"):
        _build_settings(_env_file=None, CORS_ORIGINS='{"bad": 1}')

    with pytest.raises(ValidationError, match="Invalid JSON"):
        _build_settings(_env_file=None, CORS_ORIGINS="[bad-json")

    with pytest.raises(ValidationError, match="list or string"):
        _build_settings(_env_file=None, CORS_ORIGINS=12345)


def test_cookie_secure_toggle_and_reverse_proxy_ip_extraction(
    sec_env: tuple[TestClient, sessionmaker[Session]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Kiểm tra COOKIE_SECURE cho HTTP dev và trích xuất X-Forwarded-For."""
    client, SessionLocal = sec_env

    # Dev HTTP: tắt COOKIE_SECURE -> Set-Cookie không gắn cờ Secure
    monkeypatch.setattr(settings, "COOKIE_SECURE", False)
    client.post(
        "/api/v1/auth/register",
        json={
            "email": "localdev@example.com",
            "password": "StrongPassword123!",
            "full_name": "Local Dev",
        },
        headers={
            "X-Forwarded-For": " , not-an-ip, 198.51.100.77:51234, 10.0.0.1"
        },
    )
    login_res = client.post(
        "/api/v1/auth/login",
        json={
            "email": "localdev@example.com",
            "password": "StrongPassword123!",
        },
        headers={"X-Forwarded-For": "[2001:db8::10]:443, 10.0.0.1"},
    )
    assert login_res.status_code == 200
    for cookie_hdr in login_res.headers.get_list("set-cookie"):
        assert "; secure" not in cookie_hdr.lower()

    with SessionLocal() as db:
        logs = db.query(AuditLog).order_by(AuditLog.id.asc()).all()
        assert logs[0].ip_address == "198.51.100.77"
        assert logs[1].ip_address == "2001:db8::10"

    # Kiểm tra các nhánh fallback của extract_client_ip
    req_real_ip = SimpleNamespace(
        headers={"x-forwarded-for": "", "x-real-ip": "203.0.113.88"},
        client=SimpleNamespace(host="127.0.0.1"),
    )
    assert (
        extract_client_ip(req_real_ip)  # type: ignore[arg-type]
        == "203.0.113.88"
    )

    # Chống giả mạo X-Forwarded-For sau Nginx/Caddy (ưu tiên X-Real-IP)
    req_spoofed_xff = SimpleNamespace(
        headers={
            "x-forwarded-for": "8.8.8.8, 203.0.113.5",
            "x-real-ip": "203.0.113.5",
        },
        client=SimpleNamespace(host="127.0.0.1"),
    )
    assert (
        extract_client_ip(req_spoofed_xff)  # type: ignore[arg-type]
        == "203.0.113.5"
    )

    # Ngay cả khi thiếu X-Real-IP, đọc từ phải sang vẫn chặn XFF giả ở đầu
    req_xff_only_spoof = SimpleNamespace(
        headers={"x-forwarded-for": "8.8.8.8, 203.0.113.5"},
        client=SimpleNamespace(host="127.0.0.1"),
    )
    assert (
        extract_client_ip(req_xff_only_spoof)  # type: ignore[arg-type]
        == "203.0.113.5"
    )

    # Mạng nội bộ chỉ có IP private trong X-Forwarded-For
    req_private_xff = SimpleNamespace(
        headers={"x-forwarded-for": "192.168.1.25", "x-real-ip": ""},
        client=SimpleNamespace(host="127.0.0.1"),
    )
    assert (
        extract_client_ip(req_private_xff)  # type: ignore[arg-type]
        == "192.168.1.25"
    )

    req_bad_proxy = SimpleNamespace(
        headers={"x-forwarded-for": "invalid", "x-real-ip": "invalid"},
        client=SimpleNamespace(host="192.0.2.5"),
    )
    assert (
        extract_client_ip(req_bad_proxy)  # type: ignore[arg-type]
        == "192.0.2.5"
    )

    req_no_client = SimpleNamespace(headers={}, client=None)
    assert (
        extract_client_ip(req_no_client)  # type: ignore[arg-type]
        == "127.0.0.1"
    )

    monkeypatch.setattr(settings, "TRUST_PROXY_HEADERS", False)
    assert (
        extract_client_ip(req_real_ip)  # type: ignore[arg-type]
        == "127.0.0.1"
    )


def test_hmac_sha256_integrity_and_tamper_detection() -> None:
    """Kiểm thử ký/xác minh HMAC-SHA256 phát hiện mọi sửa đổi trái phép."""
    payload = build_policy_signing_payload(
        child_id=7,
        policy_version=3,
        daily_limit_minutes=120,
        weekend_limit_minutes=180,
        schedule_matrix="1" * 336,
        blocked_app_hashes=[APP_HASH_1],
        safesearch_enforced=True,
    )
    sig = sign_hmac_sha256(payload)
    assert len(sig) == 64
    assert verify_hmac_sha256(payload, sig) is True
    assert verify_hmac_sha256(dict(payload, hmac_signature="ignored"), sig)

    # Sửa 1 trường nhỏ (quota / 1 bit lịch / app hash / safesearch / version)
    assert verify_hmac_sha256(
        dict(payload, daily_limit_minutes=121), sig
    ) is False
    assert verify_hmac_sha256(
        dict(payload, schedule_matrix="0" + ("1" * 335)), sig
    ) is False
    assert verify_hmac_sha256(
        dict(payload, blocked_app_hashes=[APP_HASH_2]), sig
    ) is False
    assert verify_hmac_sha256(
        dict(payload, safesearch_enforced=False), sig
    ) is False
    assert verify_hmac_sha256(dict(payload, policy_version=4), sig) is False
    assert verify_hmac_sha256(payload, "f" * 64) is False
    assert verify_hmac_sha256(payload, "") is False

    # Ký chuỗi và bytes trực tiếp + kiểm tra khóa rỗng & normalize_sha256_hex
    raw_sig = sign_hmac_sha256("policy-v1", secret_key="custom-secret")
    assert verify_hmac_sha256(
        b"policy-v1", raw_sig, secret_key="custom-secret"
    )
    with pytest.raises(ValueError, match="empty"):
        sign_hmac_sha256("data", secret_key="")
    with pytest.raises(ValueError, match="empty"):
        derive_child_hmac_secret(1, secret_key="")

    sec_child_1 = derive_child_hmac_secret(1)
    sec_child_2 = derive_child_hmac_secret(2)
    assert len(sec_child_1) == 64
    assert sec_child_1 != sec_child_2
    assert sec_child_1 != settings.SECRET_KEY

    assert normalize_sha256_hex("  " + "A" * 64 + " ") == "a" * 64
    with pytest.raises(ValueError, match="Invalid SHA-256"):
        normalize_sha256_hex("short")
    with pytest.raises(ValueError, match="All-zero"):
        normalize_sha256_hex("0" * 64, reject_all_zero=True)


def test_schedule_matrix_compression_decompression_and_validation() -> None:
    """Kiểm tra nén/giải nén ma trận 7x48 (336-bit) tương thích Agent TV1."""
    grid = [
        [14 <= block < 42 for block in range(BLOCKS_PER_DAY)]
        for _ in range(DAYS_PER_WEEK)
    ]
    compressed = compress_schedule_matrix(grid)
    restored = decompress_schedule_matrix(compressed)
    assert restored == grid

    # Tương thích hoàn toàn với ScheduleMatrix phía Windows Agent
    agent_matrix = ScheduleMatrix.from_encoded(compressed)
    assert [list(row) for row in agent_matrix.grid] == grid
    expected_bits = agent_matrix.to_bitstring()
    assert normalize_schedule_bitstring(compressed) == expected_bits
    assert normalize_schedule_bitstring(expected_bits) == expected_bits

    # Hỗ trợ lưới giá trị 0/1 số nguyên
    int_grid = [[1 if cell else 0 for cell in row] for row in grid]
    assert compress_schedule_matrix(int_grid) == compressed

    # Các đầu vào sai định dạng phải bị từ chối rõ ràng
    with pytest.raises(ValueError, match="42-byte Base64"):
        normalize_schedule_bitstring("!!!not-base64!!!")
    with pytest.raises(ValueError, match="42 bytes"):
        normalize_schedule_bitstring("AAAA")
    with pytest.raises(ValueError, match="7 day rows"):
        normalize_schedule_bitstring([[True] * BLOCKS_PER_DAY])
    with pytest.raises(ValueError, match="48 blocks"):
        normalize_schedule_bitstring(
            [[True] * 10 for _ in range(DAYS_PER_WEEK)]
        )
    with pytest.raises(ValueError, match="boolean or 0/1"):
        normalize_schedule_bitstring(
            [[2] * BLOCKS_PER_DAY for _ in range(DAYS_PER_WEEK)]
        )
    with pytest.raises(ValueError, match="Unsupported"):
        normalize_schedule_bitstring(123)  # type: ignore[arg-type]

    # Validate ChildCreateRequest / ChildUpdateRequest / PolicyUpdateRequest
    with pytest.raises(ValidationError):
        ChildCreateRequest(name="   ", age=10)
    upd = ChildUpdateRequest(name="  Be Minh  ", age=None)
    assert upd.name == "Be Minh"
    assert ChildUpdateRequest(name=None, age=12).name is None

    pol_req = PolicyUpdateRequest(
        schedule_matrix=compressed,
        blocked_app_hashes=[APP_HASH_1.upper(), APP_HASH_1, APP_HASH_2],
    )
    assert pol_req.schedule_matrix == expected_bits
    assert pol_req.blocked_app_hashes == [APP_HASH_1, APP_HASH_2]
    empty_pol = PolicyUpdateRequest(
        schedule_matrix=None, blocked_app_hashes=None
    )
    assert empty_pol.schedule_matrix is None
    assert empty_pol.blocked_app_hashes is None
    with pytest.raises(ValidationError):
        PolicyUpdateRequest(
            schedule_matrix=b"raw-bytes"  # type: ignore[arg-type]
        )


def test_enrollment_pin_flow_fingerprint_and_device_tokens(
    sec_env: tuple[TestClient, sessionmaker[Session]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Kiểm tra luồng ghép đôi PIN 8 số, TTL 10 phút, fingerprint & JWT."""
    client, SessionLocal = sec_env
    _, parent_headers = _register_parent_headers(client, "enroll@ogk.vn")
    child_id = _create_child(client, parent_headers, "Be An", 10)

    # Dùng PinStore với đồng hồ giả lập để test TTL 600 giây (10 phút)
    now = [5000.0]
    scoped_store = EnrollmentPinStore(ttl_seconds=600, clock=lambda: now[0])
    monkeypatch.setattr(enroll_module, "enrollment_pin_store", scoped_store)

    # Validate blank strings trong schema enroll
    blank_pin_req = client.post(
        "/api/v1/enroll/pin",
        json={"child_id": child_id, "device_name": "   "},
        headers=parent_headers,
    )
    assert blank_pin_req.status_code == 422

    # 1. Phụ huynh sinh PIN 8 số hết hạn sau 10 phút
    pin_expired_res = client.post(
        "/api/v1/enroll/pin",
        json={"child_id": child_id, "device_name": "Laptop An"},
        headers=parent_headers,
    )
    assert pin_expired_res.status_code == 200
    expired_pin = pin_expired_res.json()["pin_code"]
    assert len(expired_pin) == 8 and expired_pin.isdigit()
    assert pin_expired_res.json()["expires_in_seconds"] == 600
    assert expired_pin in pin_expired_res.json()["qr_payload"]

    now[0] += 601.0
    exp_pair_res = client.post(
        "/api/v1/enroll/pair",
        json={
            "pin_code": expired_pin,
            "device_fingerprint": FP_A,
            "hostname": "LAPTOP-AN",
        },
    )
    assert exp_pair_res.status_code == 400
    exp_err = exp_pair_res.json()["detail"]["error_code"]
    assert exp_err == "PIN_EXPIRED_OR_INVALID"

    # 2. Từ chối fingerprint không hợp lệ / toàn 0 / PIN sai định dạng
    bad_fp_res = client.post(
        "/api/v1/enroll/pair",
        json={
            "pin_code": "12345678",
            "device_fingerprint": "0" * 64,
            "hostname": "LAPTOP-AN",
        },
    )
    assert bad_fp_res.status_code == 400
    bad_fp_err = bad_fp_res.json()["detail"]["error_code"]
    assert bad_fp_err == "INVALID_DEVICE_FINGERPRINT"

    bad_pin_fmt = client.post(
        "/api/v1/enroll/pair",
        json={
            "pin_code": "abc",
            "device_fingerprint": FP_A,
            "hostname": "LAPTOP-AN",
        },
    )
    assert bad_pin_fmt.status_code == 400
    assert (
        bad_pin_fmt.json()["detail"]["error_code"] == "PIN_EXPIRED_OR_INVALID"
    )

    # 3. Sinh PIN hợp lệ, kiểm tra thử PIN sai 8 số và ghép đôi thành công
    pin_res = client.post(
        "/api/v1/enroll/pin",
        json={"child_id": child_id, "device_name": "PC Hoc Tap"},
        headers=parent_headers,
    )
    assert pin_res.status_code == 200
    valid_pin = pin_res.json()["pin_code"]
    wrong_8_pin = "99999999" if valid_pin != "99999999" else "00000000"
    wrong_pair = client.post(
        "/api/v1/enroll/pair",
        json={
            "pin_code": wrong_8_pin,
            "device_fingerprint": FP_A,
            "hostname": "DESKTOP-AN",
        },
    )
    assert wrong_pair.status_code == 400

    # Phần cứng giống nhau không thể ghép đôi trùng (409 DEVICE_ALREADY_PAIRED)
    pair_res = client.post(
        "/api/v1/enroll/pair",
        json={
            "pin": valid_pin,
            "fingerprint": FP_A.upper(),
            "hostname": "DESKTOP-AN",
            "os_version": "Windows 11 x64",
        },
        headers={"X-Forwarded-For": "198.51.100.25"},
    )
    assert pair_res.status_code == 200
    pair_body = pair_res.json()
    device_id = pair_body["device_id"]
    dev_access = pair_body["access_token"]
    dev_refresh = pair_body["refresh_token"]
    assert pair_body["child_id"] == child_id
    assert pair_body["policy_version"] == 1
    assert pair_body["hmac_secret"] == derive_child_hmac_secret(child_id)

    access_claims = decode_token(dev_access, expected_type="access")
    assert access_claims["role"] == "device"
    assert access_claims["device_id"] == device_id
    assert access_claims["fingerprint_hash"] == FP_A

    # Dùng lại PIN cũ -> thất bại (single-use)
    assert scoped_store.consume_pin("00000000") is None
    replay_res = client.post(
        "/api/v1/enroll/pair",
        json={
            "pin_code": valid_pin,
            "device_fingerprint": FP_B,
            "hostname": "OTHER-PC",
        },
    )
    assert replay_res.status_code == 400

    # Sinh PIN mới nhưng dùng lại phần cứng FP_A -> 409 DEVICE_ALREADY_PAIRED
    pin2_res = client.post(
        "/api/v1/enroll/pin",
        json={"child_id": child_id},
        headers=parent_headers,
    )
    dup_hw_res = client.post(
        "/api/v1/enroll/pair",
        json={
            "pin_code": pin2_res.json()["pin_code"],
            "device_fingerprint": FP_A,
            "hostname": "CLONED-PC",
        },
    )
    assert dup_hw_res.status_code == 409
    assert (
        dup_hw_res.json()["detail"]["error_code"] == "DEVICE_ALREADY_PAIRED"
    )

    # 4. Token thiết bị KHÔNG được phép gọi API dành cho phụ huynh
    dev_headers = {"Authorization": f"Bearer {dev_access}"}
    me_res = client.get("/api/v1/auth/me", headers=dev_headers)
    assert me_res.status_code == 401
    assert (
        client.post(
            "/api/v1/enroll/pin",
            json={"child_id": child_id},
            headers=dev_headers,
        ).status_code
        == 401
    )

    # 5. Làm mới Device Token và kiểm định fingerprint
    refresh_ok = client.post(
        "/api/v1/enroll/refresh",
        json={"refresh_token": dev_refresh, "device_fingerprint": FP_A},
    )
    assert refresh_ok.status_code == 200
    assert refresh_ok.json()["device_id"] == device_id
    assert refresh_ok.json()["hmac_secret"] == derive_child_hmac_secret(
        child_id
    )

    assert client.post(
        "/api/v1/enroll/refresh",
        json={"refresh_token": dev_refresh, "device_fingerprint": FP_A},
    ).status_code == 401
    dev_refresh = refresh_ok.json()["refresh_token"]
    refresh_mismatch = client.post(
        "/api/v1/enroll/refresh",
        json={"refresh_token": dev_refresh, "device_fingerprint": FP_B},
    )
    assert refresh_mismatch.status_code == 403
    assert (
        refresh_mismatch.json()["detail"]["error_code"]
        == "DEVICE_FINGERPRINT_MISMATCH"
    )

    refresh_bad_fp = client.post(
        "/api/v1/enroll/refresh",
        json={"refresh_token": dev_refresh, "device_fingerprint": "bad"},
    )
    assert refresh_bad_fp.status_code == 400

    expired_dev_ref = create_refresh_token(
        device_id,
        extra_claims={
            "role": "device",
            "device_id": device_id,
            "child_id": child_id,
            "fingerprint_hash": FP_A,
        },
        expires_delta=timedelta(seconds=-5),
    )
    assert (
        client.post(
            "/api/v1/enroll/refresh", json={"refresh_token": expired_dev_ref}
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/api/v1/enroll/refresh", json={"refresh_token": "not-jwt"}
        ).status_code
        == 401
    )

    # Token không phải role device / thiếu claim / sai fingerprint claim
    parent_refresh = create_refresh_token(1, extra_claims={"role": "parent"})
    assert (
        client.post(
            "/api/v1/enroll/refresh", json={"refresh_token": parent_refresh}
        ).status_code
        == 401
    )
    missing_claims_ref = create_refresh_token(
        device_id, extra_claims={"role": "device"}
    )
    assert (
        client.post(
            "/api/v1/enroll/refresh",
            json={"refresh_token": missing_claims_ref},
        ).status_code
        == 401
    )
    wrong_fp_claim_ref = create_refresh_token(
        device_id,
        extra_claims={
            "role": "device",
            "device_id": device_id,
            "child_id": child_id,
            "fingerprint_hash": FP_B,
        },
    )
    assert (
        client.post(
            "/api/v1/enroll/refresh",
            json={"refresh_token": wrong_fp_claim_ref},
        ).status_code
        == 403
    )

    # 6. Liệt kê thiết bị và hủy ghép đôi để ghép lại
    all_devs = client.get("/api/v1/enroll/devices", headers=parent_headers)
    assert all_devs.status_code == 200
    assert len(all_devs.json()) == 1

    by_child = client.get(
        f"/api/v1/enroll/devices?child_id={child_id}", headers=parent_headers
    )
    assert by_child.status_code == 200
    assert by_child.json()[0]["device_id"] == device_id

    unpair_res = client.delete(
        f"/api/v1/enroll/devices/{device_id}", headers=parent_headers
    )
    assert unpair_res.status_code == 200

    # Thiết bị đã xóa -> token thiết bị không còn hợp lệ
    assert (
        client.get("/api/v1/policy/current", headers=dev_headers).status_code
        == 401
    )
    with SessionLocal() as db:
        assert db.query(Device).count() == 0


def test_policy_crud_versioning_audit_logs_and_ws_sync_policy(
    sec_env: tuple[TestClient, sessionmaker[Session]],
) -> None:
    """Kiểm thử CRUD hồ sơ, policy_version, audit_logs NT5 và WS SYNC."""
    client, SessionLocal = sec_env
    _, parent_headers = _register_parent_headers(client, "policy@ogk.vn")

    # 1. CRUD hồ sơ trẻ
    child_id = _create_child(client, parent_headers, "Be Binh", 9)
    children_res = client.get(
        "/api/v1/policy/children", headers=parent_headers
    )
    assert children_res.status_code == 200
    assert len(children_res.json()) == 1

    detail_res = client.get(
        f"/api/v1/policy/children/{child_id}", headers=parent_headers
    )
    assert detail_res.status_code == 200
    assert detail_res.json()["name"] == "Be Binh"

    update_child = client.put(
        f"/api/v1/policy/children/{child_id}",
        json={"name": "Be Binh Pro", "age": 10},
        headers={**parent_headers, "X-Forwarded-For": "203.0.113.55"},
    )
    assert update_child.status_code == 200
    assert update_child.json()["name"] == "Be Binh Pro"
    assert update_child.json()["age"] == 10

    # Nạp DomainRule để kiểm tra blocked_domains & whitelist_domains
    with SessionLocal() as db:
        db.add_all(
            [
                DomainRule(
                    domain="tiktok.com",
                    category="social",
                    is_blocked=True,
                    is_whitelist=False,
                ),
                DomainRule(
                    domain="111.vn",
                    category="emergency",
                    is_blocked=False,
                    is_whitelist=True,
                ),
            ]
        )
        db.commit()

    # Ghép đôi thiết bị và kết nối WebSocket lắng nghe SYNC_POLICY
    pin = client.post(
        "/api/v1/enroll/pin",
        json={"child_id": child_id},
        headers=parent_headers,
    ).json()["pin_code"]
    pair_data = client.post(
        "/api/v1/enroll/pair",
        json={
            "pin_code": pin,
            "device_fingerprint": FP_A,
            "hostname": "BINH-PC",
        },
    ).json()
    device_id = pair_data["device_id"]
    dev_headers = {"Authorization": f"Bearer {pair_data['access_token']}"}

    # Kiểm tra GET /policy/current cho cả phụ huynh & thiết bị
    no_child_res = client.get(
        "/api/v1/policy/current", headers=parent_headers
    )
    assert no_child_res.status_code == 400
    parent_pol = client.get(
        f"/api/v1/policy/current?child_id={child_id}", headers=parent_headers
    )
    assert parent_pol.status_code == 200
    assert parent_pol.json()["policy_version"] == 1
    assert parent_pol.json()["blocked_domains"] == ["tiktok.com"]
    assert {"111.vn", "hcmus.edu.vn"} <= set(
        parent_pol.json()["whitelist_domains"]
    )

    bad_hdr_dev = {**dev_headers, "X-Device-Fingerprint": FP_B}
    assert (
        client.get("/api/v1/policy/current", headers=bad_hdr_dev).status_code
        == 403
    )

    good_hdr_dev = {**dev_headers, "X-Device-Fingerprint": FP_A}
    dev_pol = client.get("/api/v1/policy/current", headers=good_hdr_dev)
    assert dev_pol.status_code == 200
    assert dev_pol.json()["policy_version"] == 1

    # 2. Cập nhật Policy với ma trận 7x48 -> tăng version, ghi NT5 & đẩy WS
    custom_grid = [
        [14 <= block < 40 for block in range(BLOCKS_PER_DAY)]
        for _ in range(DAYS_PER_WEEK)
    ]
    with client.websocket_connect(
        f"/ws/commands?client_type=agent&device_id={device_id}",
        headers=dev_headers,
    ) as agent_ws:
        upd_pol = client.put(
            f"/api/v1/policy/{child_id}",
            json={
                "daily_limit_minutes": 90,
                "weekend_limit_minutes": 150,
                "schedule_matrix": custom_grid,
                "blocked_app_hashes": [APP_HASH_1, APP_HASH_2],
                "safesearch_enforced": True,
            },
            headers={**parent_headers, "X-Forwarded-For": "198.51.100.99"},
        )
        assert upd_pol.status_code == 200
        body = upd_pol.json()
        assert body["policy_version"] == 2
        assert body["daily_limit_minutes"] == 90
        assert body["weekend_limit_minutes"] == 150
        assert (
            decompress_schedule_matrix(body["schedule_matrix_compressed"])
            == custom_grid
        )
        assert body["sync_dispatch"][0]["action"] == "SYNC_POLICY"
        assert body["sync_dispatch"][0]["status"] == "SENT"

        ws_frame = json.loads(agent_ws.receive_text())
        assert ws_frame["type"] == "EMERGENCY_COMMAND"
        assert ws_frame["action"] == "SYNC_POLICY"
        assert ws_frame["params"]["policy_version"] == 2
        assert ws_frame["params"]["hmac_signature"] == body["hmac_signature"]

    # Đối chiếu chéo 100% với LocalCache của Windows Agent (TV1):
    # save_policy() -> load_policy() -> verify_hmac_sha256 bằng hmac_secret
    agent_cache = LocalCache(
        Path(str(SessionLocal.kw["bind"].url.database)).parent
        / "agent_verify.db"
    )
    agent_cache.save_policy(body)
    loaded_offline = agent_cache.load_policy()
    assert loaded_offline is not None
    offline_signing = build_policy_signing_payload(
        child_id=loaded_offline["child_id"],
        policy_version=loaded_offline["policy_version"],
        daily_limit_minutes=loaded_offline["daily_limit_minutes"],
        weekend_limit_minutes=loaded_offline["weekend_limit_minutes"],
        schedule_matrix=loaded_offline["schedule_matrix"],
        blocked_app_hashes=loaded_offline["blocked_app_hashes"],
        blocked_domains=loaded_offline["blocked_domains"],
        whitelist_domains=loaded_offline["whitelist_domains"],
        safesearch_enforced=loaded_offline["safesearch_enforced"],
    )
    assert verify_hmac_sha256(
        offline_signing,
        loaded_offline["hmac_signature"],
        secret_key=pair_data["hmac_secret"],
    )
    # Nếu trẻ tự xóa blocked_domains trong SQLite cục bộ -> HMAC phát hiện ngay
    assert (
        verify_hmac_sha256(
            dict(offline_signing, blocked_domains=[]),
            loaded_offline["hmac_signature"],
            secret_key=pair_data["hmac_secret"],
        )
        is False
    )

    # Cập nhật lần nữa không truyền trường tùy chọn -> version == 3
    upd_pol_3 = client.put(
        f"/api/v1/policy/{child_id}",
        json={"daily_limit_minutes": 60},
        headers=parent_headers,
    )
    assert upd_pol_3.status_code == 200
    assert upd_pol_3.json()["policy_version"] == 3
    assert upd_pol_3.json()["weekend_limit_minutes"] == 150

    # Kiểm tra NT5: cả phụ huynh và trẻ (device) đều xem được audit_logs
    parent_logs = client.get(
        f"/api/v1/policy/{child_id}/audit-logs", headers=parent_headers
    )
    dev_logs = client.get(
        f"/api/v1/policy/{child_id}/audit-logs", headers=dev_headers
    )
    assert parent_logs.status_code == 200
    assert dev_logs.status_code == 200
    update_entries = [
        entry
        for entry in dev_logs.json()
        if entry["action"] == "UPDATE_POLICY"
    ]
    assert len(update_entries) == 2
    assert any(
        entry["ip_address"] == "198.51.100.99" for entry in update_entries
    )

    # Kiểm tra phát hiện giả mạo dữ liệu Policy trực tiếp trong DB
    with SessionLocal() as db:
        latest = (
            db.query(Policy)
            .filter(Policy.child_id == child_id)
            .order_by(Policy.version.desc())
            .first()
        )
        assert latest is not None
        latest.daily_limit_minutes = 999
        latest.blocked_app_hashes = '"not-a-list"'
        db.commit()

    tamper_res = client.get(
        f"/api/v1/policy/{child_id}", headers=parent_headers
    )
    assert tamper_res.status_code == 409
    rejected = client.put(
        f"/api/v1/policy/{child_id}",
        json={"safesearch_enforced": True},
        headers=parent_headers,
    )
    assert rejected.status_code == 409
    tamper_err = tamper_res.json()["detail"]["error_code"]
    assert tamper_err == "POLICY_INTEGRITY_ERROR"

    # Xóa hồ sơ trẻ và verify xóa sạch
    del_res = client.delete(
        f"/api/v1/policy/children/{child_id}", headers=parent_headers
    )
    assert del_res.status_code == 200
    with SessionLocal() as db:
        assert db.query(Child).filter(Child.id == child_id).first() is None


def test_idor_protection_across_parents_and_devices(
    sec_env: tuple[TestClient, sessionmaker[Session]],
) -> None:
    """Kiểm thử chống IDOR toàn diện giữa Phụ huynh A/B và Thiết bị A/B."""
    client, SessionLocal = sec_env
    _, parent_a_hdrs = _register_parent_headers(client, "parent.a@ogk.vn", "A")
    _, parent_b_hdrs = _register_parent_headers(client, "parent.b@ogk.vn", "B")

    child_a = _create_child(client, parent_a_hdrs, "Con Nha A", 11)
    child_b = _create_child(client, parent_b_hdrs, "Con Nha B", 12)

    pin_a = client.post(
        "/api/v1/enroll/pin",
        json={"child_id": child_a},
        headers=parent_a_hdrs,
    ).json()["pin_code"]
    dev_a = client.post(
        "/api/v1/enroll/pair",
        json={
            "pin_code": pin_a,
            "device_fingerprint": FP_A,
            "hostname": "PC-A",
        },
    ).json()
    dev_a_id = dev_a["device_id"]
    dev_a_hdrs = {"Authorization": f"Bearer {dev_a['access_token']}"}

    # Phụ huynh B không được thao tác trên hồ sơ trẻ / thiết bị / policy của A
    idor_requests = [
        client.post(
            "/api/v1/enroll/pin",
            json={"child_id": child_a},
            headers=parent_b_hdrs,
        ),
        client.get(
            f"/api/v1/enroll/devices?child_id={child_a}",
            headers=parent_b_hdrs,
        ),
        client.delete(
            f"/api/v1/enroll/devices/{dev_a_id}",
            headers=parent_b_hdrs,
        ),
        client.get(
            f"/api/v1/policy/children/{child_a}", headers=parent_b_hdrs
        ),
        client.put(
            f"/api/v1/policy/children/{child_a}",
            json={"name": "Hack"},
            headers=parent_b_hdrs,
        ),
        client.delete(
            f"/api/v1/policy/children/{child_a}", headers=parent_b_hdrs
        ),
        client.get(f"/api/v1/policy/{child_a}", headers=parent_b_hdrs),
        client.put(
            f"/api/v1/policy/{child_a}",
            json={"daily_limit_minutes": 0},
            headers=parent_b_hdrs,
        ),
        client.get(
            f"/api/v1/policy/current?child_id={child_a}",
            headers=parent_b_hdrs,
        ),
        client.get(
            f"/api/v1/policy/{child_a}/audit-logs", headers=parent_b_hdrs
        ),
        # Thiết bị của trẻ A không được đọc policy / audit log của trẻ B
        client.get(
            f"/api/v1/policy/current?child_id={child_b}", headers=dev_a_hdrs
        ),
        client.get(
            f"/api/v1/policy/{child_b}/audit-logs", headers=dev_a_hdrs
        ),
        # child_id không tồn tại cũng trả 403 đồng nhất chống dò quét
        client.get("/api/v1/policy/99999", headers=parent_b_hdrs),
    ]
    for res in idor_requests:
        assert res.status_code == 403

    # Kiểm tra ensure_latest_policy tự khởi tạo khi DB chưa có policy
    with SessionLocal() as db:
        db.query(Policy).filter(Policy.child_id == child_b).delete()
        db.commit()
    recreated = client.get(
        f"/api/v1/policy/{child_b}", headers=parent_b_hdrs
    )
    assert recreated.status_code == 200
    assert recreated.json()["policy_version"] == 1

    # Kiểm tra token tạo giả (role=device nhưng thiếu claim hợp lệ)
    fake_parent_tok = create_access_token(
        "dev_fake", extra_claims={"role": "device", "device_id": "dev_fake"}
    )
    assert (
        client.get(
            "/api/v1/policy/current",
            headers={"Authorization": f"Bearer {fake_parent_tok}"},
        ).status_code
        == 401
    )
