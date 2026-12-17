"""
Unit Test cho Xác thực Phụ huynh bảo mật cao (F5 - 28/11):
- Băm và kiểm chứng mật khẩu Argon2id
- Ký và giải mã JWT Access Token (15 phút) & Refresh Token (7 ngày)
- Các API /register, /login, /refresh, /logout, /me
- Cookie HttpOnly; SameSite=Lax; Secure
- Giới hạn đăng nhập sai quá 5 lần liên tiếp -> khóa tạm thời 15 phút
"""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient
from jose import jwt
from pydantic import ValidationError
from sqlalchemy import create_engine
from sqlalchemy import event as sa_event
from sqlalchemy.orm import Session, sessionmaker

from server.app.api.v1 import auth as auth_module
from server.app.api.v1.auth import (
    CSRF_COOKIE_NAME,
    CSRF_HEADER_NAME,
    LoginRateLimiter,
    _revoke_jti,
    login_rate_limiter,
)
from server.app.core.config import Settings, settings
from server.app.core.security import (
    InvalidTokenError,
    TokenExpiredError,
    create_access_token,
    create_refresh_token,
    decode_token,
    extract_client_ip,
    hash_password,
    is_https_request,
    is_same_origin_request,
    resolve_cookie_secure,
    verify_password,
)
from server.app.db.base import Base
from server.app.db.session import get_db, set_sqlite_pragma
from server.app.main import app
from server.app.models.auth_session import AuthSession, RevokedToken
from server.app.models.user import User
from server.app.schemas.auth import LoginRequest, RegisterRequest


@pytest.fixture
def auth_client(tmp_path: Path) -> Iterator[TestClient]:
    """Tạo CSDL SQLite WAL cô lập và TestClient HTTPS cho từng test case."""
    db_file = tmp_path / "auth_test.db"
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
    try:
        # Dùng https://testserver để cookie Secure được gửi ở các request sau
        with TestClient(app, base_url="https://testserver") as client:
            yield client
    finally:
        login_rate_limiter.clear()
        app.dependency_overrides.pop(get_db, None)
        test_engine.dispose()


def _register_and_login(
    client: TestClient,
    email: str = "parent@example.com",
    password: str = "StrongPass123!",
    full_name: str = "Nguyen Van Tam",
):
    reg_res = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": password,
            "full_name": full_name,
        },
    )
    assert reg_res.status_code == 201
    login_res = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
    )
    assert login_res.status_code == 200
    return reg_res, login_res


def test_argon2id_password_hashing_and_verification() -> None:
    """Kiểm tra băm mật khẩu Argon2id, salt ngẫu nhiên và xử lý lỗi."""
    hashed_1 = hash_password("MySecretPass#2026")
    hashed_2 = hash_password("MySecretPass#2026")

    assert hashed_1.startswith("$argon2id$")
    assert hashed_1 != hashed_2
    assert verify_password("MySecretPass#2026", hashed_1) is True
    assert verify_password("WrongPass", hashed_1) is False
    assert verify_password("", hashed_1) is False
    assert verify_password("MySecretPass#2026", "") is False
    assert verify_password("MySecretPass#2026", "not-a-valid-hash") is False

    with pytest.raises(ValueError, match="empty"):
        hash_password("")


def test_jwt_access_and_refresh_tokens() -> None:
    """Kiểm tra ký và giải mã Access Token 15 phút & Refresh Token 7 ngày."""
    access = create_access_token(
        subject=42, extra_claims={"email": "p@ogk.vn", "role": "parent"}
    )
    refresh = create_refresh_token(subject=42)

    access_payload = decode_token(access, expected_type="access")
    assert access_payload["sub"] == "42"
    assert access_payload["type"] == "access"
    assert access_payload["email"] == "p@ogk.vn"
    assert access_payload["role"] == "parent"
    assert access_payload["exp"] - access_payload["iat"] == 15 * 60

    refresh_payload = decode_token(refresh, expected_type="refresh")
    assert refresh_payload["sub"] == "42"
    assert refresh_payload["type"] == "refresh"
    assert refresh_payload["exp"] - refresh_payload["iat"] == 7 * 24 * 3600

    with pytest.raises(InvalidTokenError, match="Unexpected token type"):
        decode_token(refresh, expected_type="access")

    with pytest.raises(InvalidTokenError, match="Invalid token"):
        decode_token("tampered.jwt.token")

    expired = create_access_token(
        subject=42, expires_delta=timedelta(seconds=-5)
    )
    with pytest.raises(TokenExpiredError, match="expired"):
        decode_token(expired, expected_type="access")

    no_sub_token = jwt.encode(
        {"type": "access", "exp": datetime.now(UTC) + timedelta(minutes=5)},
        settings.SECRET_KEY,
        algorithm=settings.ALGORITHM,
    )
    with pytest.raises(InvalidTokenError, match="subject"):
        decode_token(no_sub_token, expected_type="access")


def test_auth_schema_validation_edge_cases() -> None:
    """Kiểm tra validate schema cho họ tên rỗng và email sai kiểu."""
    with pytest.raises(ValidationError):
        RegisterRequest(
            email="parent@example.com",
            password="StrongPassword123",
            full_name="   ",
        )

    with pytest.raises(ValidationError):
        RegisterRequest.model_validate(
            {
                "email": 12345,
                "password": "StrongPassword123",
                "full_name": "Parent",
            }
        )

    with pytest.raises(ValidationError):
        LoginRequest.model_validate({"email": 12345, "password": "secret"})

    with pytest.raises(ValidationError):
        RegisterRequest(
            email="parent@example.com",
            password="ShortPass",  # 9 ký tự < chuẩn F5 tối thiểu 10 ký tự
            full_name="Parent",
        )


def test_register_and_duplicate_email_rejection(
    auth_client: TestClient,
) -> None:
    """Kiểm tra đăng ký phụ huynh thành công và chặn email trùng lặp."""
    res = auth_client.post(
        "/api/v1/auth/register",
        json={
            "email": "  Parent@Example.COM ",
            "password": "StrongPassword123!",
            "full_name": "  Phu Huynh A  ",
        },
    )
    assert res.status_code == 201
    data = res.json()
    assert data["email"] == "parent@example.com"
    assert data["full_name"] == "Phu Huynh A"
    assert data["role"] == "parent"
    assert "password_hash" not in data

    dup_res = auth_client.post(
        "/api/v1/auth/register",
        json={
            "email": "parent@example.com",
            "password": "AnotherPassword123!",
            "full_name": "Duplicate",
        },
    )
    assert dup_res.status_code == 409
    assert dup_res.json()["detail"]["error_code"] == "EMAIL_ALREADY_EXISTS"


def test_login_sets_secure_httponly_samesite_cookies(
    auth_client: TestClient,
) -> None:
    """Kiểm tra đăng nhập trả Bearer JWT và Cookie HttpOnly/SameSite/Secure."""
    _, login_res = _register_and_login(auth_client)
    body = login_res.json()

    assert body["token_type"] == "bearer"
    assert body["expires_in"] == 900
    assert body["user"]["email"] == "parent@example.com"
    assert body["user"]["role"] == "parent"

    decoded = decode_token(body["access_token"], expected_type="access")
    assert decoded["sub"] == str(body["user"]["id"])

    set_cookie_headers = login_res.headers.get_list("set-cookie")
    assert len(set_cookie_headers) == 3

    access_header = next(
        h for h in set_cookie_headers if h.startswith("access_token=")
    )
    refresh_header = next(
        h for h in set_cookie_headers if h.startswith("refresh_token=")
    )
    csrf_header = next(
        h for h in set_cookie_headers if h.startswith("ogk_csrf_token=")
    )

    for header in (access_header, refresh_header):
        lowered = header.lower()
        assert "httponly" in lowered
        assert "samesite=lax" in lowered
        assert "secure" in lowered

    assert "httponly" not in csrf_header.lower()
    assert "samesite=lax" in csrf_header.lower()
    assert "secure" in csrf_header.lower()

    assert "max-age=900" in access_header.lower()
    assert "max-age=43200" in refresh_header.lower()
    assert "max-age=43200" in csrf_header.lower()


def test_login_invalid_credentials_unknown_and_wrong_password(
    auth_client: TestClient,
) -> None:
    """Kiểm tra sai mật khẩu và email không tồn tại đều trả 401 đồng nhất."""
    _register_and_login(auth_client, email="real@example.com")

    wrong_pw = auth_client.post(
        "/api/v1/auth/login",
        json={"email": "real@example.com", "password": "WrongPassword!"},
    )
    assert wrong_pw.status_code == 401
    assert wrong_pw.json()["detail"]["error_code"] == "INVALID_CREDENTIALS"

    unknown_email = auth_client.post(
        "/api/v1/auth/login",
        json={"email": "missing@example.com", "password": "WrongPassword!"},
    )
    assert unknown_email.status_code == 401
    assert (
        unknown_email.json()["detail"]["error_code"] == "INVALID_CREDENTIALS"
    )


def test_login_rate_limit_lockout_and_15_min_unlock(
    auth_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Kiểm tra sai quá 5 lần liên tiếp sẽ khóa tài khoản trong 15 phút."""
    now = [1000.0]
    scoped_limiter = LoginRateLimiter(
        max_attempts=5,
        lockout_seconds=900,
        clock=lambda: now[0],
    )
    monkeypatch.setattr(auth_module, "login_rate_limiter", scoped_limiter)

    _register_and_login(auth_client, email="victim@example.com")

    # Sai 3 lần rồi đăng nhập đúng 1 lần -> bộ đếm lỗi phải được reset về 0
    for _ in range(3):
        res = auth_client.post(
            "/api/v1/auth/login",
            json={"email": "victim@example.com", "password": "bad"},
        )
        assert res.status_code == 401

    ok_res = auth_client.post(
        "/api/v1/auth/login",
        json={"email": "victim@example.com", "password": "StrongPass123!"},
    )
    assert ok_res.status_code == 200

    # Sai 5 lần liên tiếp -> từ lần thứ 6 phải bị khóa tạm thời (429)
    for _ in range(5):
        fail_res = auth_client.post(
            "/api/v1/auth/login",
            json={"email": "victim@example.com", "password": "wrong-pass"},
        )
        assert fail_res.status_code == 401

    # Lần thứ 6 dù nhập ĐÚNG mật khẩu vẫn bị chặn trong cửa sổ khóa 15 phút
    locked_res = auth_client.post(
        "/api/v1/auth/login",
        json={"email": "victim@example.com", "password": "StrongPass123!"},
    )
    assert locked_res.status_code == 429
    assert locked_res.json()["detail"]["error_code"] == "ACCOUNT_LOCKED"
    assert int(locked_res.headers["Retry-After"]) == 900

    # Sau 14 phút vẫn đang bị khóa (còn 60 giây)
    now[0] += 840.0
    still_locked = auth_client.post(
        "/api/v1/auth/login",
        json={"email": "victim@example.com", "password": "StrongPass123!"},
    )
    assert still_locked.status_code == 429
    assert int(still_locked.headers["Retry-After"]) == 60

    # Sau đủ 15 phút (900 giây) tài khoản tự động mở khóa
    now[0] += 60.0
    assert scoped_limiter.is_locked("victim@example.com") == (False, 0)
    unlocked_res = auth_client.post(
        "/api/v1/auth/login",
        json={"email": "victim@example.com", "password": "StrongPass123!"},
    )
    assert unlocked_res.status_code == 200


def test_me_refresh_and_logout_flows(auth_client: TestClient) -> None:
    """Kiểm tra luồng /me (Bearer & Cookie), /refresh và /logout."""
    _, login_res = _register_and_login(auth_client)
    access_token = login_res.json()["access_token"]

    # 1. Truy cập /me bằng HttpOnly cookie sau khi đăng nhập
    me_cookie = auth_client.get("/api/v1/auth/me")
    assert me_cookie.status_code == 200
    assert me_cookie.json()["email"] == "parent@example.com"

    # 2. Truy cập /me bằng Bearer header (client mới không có cookie)
    with TestClient(app, base_url="https://testserver") as bearer_client:
        me_bearer = bearer_client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        assert me_bearer.status_code == 200
        assert me_bearer.json()["email"] == "parent@example.com"

        # Thiếu thông tin xác thực
        no_auth = bearer_client.get("/api/v1/auth/me")
        assert no_auth.status_code == 401
        assert no_auth.json()["detail"]["error_code"] == "NOT_AUTHENTICATED"

        # Access token đã hết hạn
        expired_access = create_access_token(
            subject=me_bearer.json()["id"],
            expires_delta=timedelta(seconds=-10),
        )
        exp_res = bearer_client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {expired_access}"},
        )
        assert exp_res.status_code == 401
        assert exp_res.json()["detail"]["error_code"] == "TOKEN_EXPIRED"

        # Từ chối dùng refresh token thay cho access token
        refresh_tok = create_refresh_token(subject=me_bearer.json()["id"])
        wrong_type = bearer_client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {refresh_tok}"},
        )
        assert wrong_type.status_code == 401
        assert wrong_type.json()["detail"]["error_code"] == "INVALID_TOKEN"

        # Từ chối token có trường sub không phải số nguyên
        bad_sub_tok = create_access_token(subject="not-an-int")
        bad_sub_res = bearer_client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {bad_sub_tok}"},
        )
        assert bad_sub_res.status_code == 401
        assert bad_sub_res.json()["detail"]["error_code"] == "INVALID_TOKEN"

        # Từ chối token trỏ tới user không còn tồn tại trong DB
        ghost_tok = create_access_token(subject=999999)
        ghost_res = bearer_client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {ghost_tok}"},
        )
        assert ghost_res.status_code == 401
        assert ghost_res.json()["detail"]["error_code"] == "INVALID_TOKEN"

    # 3. Làm mới token âm thầm bằng cookie refresh_token + X-CSRF-Token
    csrf_1 = auth_client.cookies.get(CSRF_COOKIE_NAME) or ""
    old_refresh_cookie = auth_client.cookies.get("refresh_token") or ""
    refresh_res = auth_client.post(
        "/api/v1/auth/refresh",
        headers={CSRF_HEADER_NAME: csrf_1},
    )
    assert refresh_res.status_code == 200
    refreshed_body = refresh_res.json()
    refreshed_access = refreshed_body["access_token"]
    assert refreshed_access != access_token
    assert refreshed_body["expires_in"] == 900

    # Refresh token đã xoay vòng không thể dùng lại
    replay_refresh = TestClient(app, base_url="https://testserver")
    with replay_refresh as rc:
        rc.cookies.set("refresh_token", old_refresh_cookie)
        rc.cookies.set(CSRF_COOKIE_NAME, "csrf-replay")
        rep_res = rc.post(
            "/api/v1/auth/refresh",
            headers={CSRF_HEADER_NAME: "csrf-replay"},
        )
        assert rep_res.status_code == 401
        assert rep_res.json()["detail"]["error_code"] == "TOKEN_REVOKED"

    # 4. Đăng xuất hủy phiên phía máy chủ & xóa cookie phiên đăng nhập
    csrf_2 = auth_client.cookies.get(CSRF_COOKIE_NAME) or ""
    saved_refresh_before_logout = (
        auth_client.cookies.get("refresh_token") or ""
    )
    logout_res = auth_client.post(
        "/api/v1/auth/logout",
        headers={CSRF_HEADER_NAME: csrf_2},
    )
    assert logout_res.status_code == 200
    assert logout_res.json()["message"] == "Đăng xuất thành công."

    after_logout_me = auth_client.get("/api/v1/auth/me")
    assert after_logout_me.status_code == 401

    # Token Bearer hoặc Cookie cũ đều bị từ chối sau khi logout (F5)
    with TestClient(app, base_url="https://testserver") as post_logout:
        for old_tok in (access_token, refreshed_access):
            revoked_bearer = post_logout.get(
                "/api/v1/auth/me",
                headers={"Authorization": f"Bearer {old_tok}"},
            )
            assert revoked_bearer.status_code == 401
            assert revoked_bearer.json()["detail"]["error_code"] in {
                "TOKEN_REVOKED",
                "SESSION_REVOKED",
            }

        post_logout.cookies.set("refresh_token", saved_refresh_before_logout)
        post_logout.cookies.set(CSRF_COOKIE_NAME, "csrf-post-logout")
        revoked_refresh = post_logout.post(
            "/api/v1/auth/refresh",
            headers={CSRF_HEADER_NAME: "csrf-post-logout"},
        )
        assert revoked_refresh.status_code == 401

        # Logout lần nữa với cùng access_token ở cả Bearer + Cookie & token lỗi
        post_logout.cookies.clear()
        post_logout.cookies.set("access_token", "not-a-valid-jwt")
        post_logout.cookies.set(CSRF_COOKIE_NAME, "csrf-dup-logout")
        dup_logout = post_logout.post(
            "/api/v1/auth/logout",
            headers={
                "Authorization": f"Bearer {refreshed_access}",
                CSRF_HEADER_NAME: "csrf-dup-logout",
            },
        )
        assert dup_logout.status_code == 200

        # Logout với token hợp lệ nhưng không có jti và sub không phải int
        no_jti_tok = jwt.encode(
            {
                "sub": "bad-int",
                "type": "access",
                "exp": datetime.now(UTC) + timedelta(minutes=5),
            },
            settings.SECRET_KEY,
            algorithm=settings.ALGORITHM,
        )
        no_jti_logout = post_logout.post(
            "/api/v1/auth/logout",
            headers={"Authorization": f"Bearer {no_jti_tok}"},
        )
        assert no_jti_logout.status_code == 200


def test_refresh_error_cases(auth_client: TestClient) -> None:
    """Kiểm tra xử lý lỗi của /refresh khi thiếu/hết hạn/sai token."""
    # Thiếu cookie refresh_token
    missing = auth_client.post("/api/v1/auth/refresh")
    assert missing.status_code == 401
    assert missing.json()["detail"]["error_code"] == "MISSING_REFRESH_TOKEN"

    # Refresh token đã hết hạn
    expired_refresh = create_refresh_token(
        subject=1, expires_delta=timedelta(seconds=-10)
    )
    auth_client.cookies.set("refresh_token", expired_refresh)
    auth_client.cookies.set(CSRF_COOKIE_NAME, "csrf-test")
    exp_res = auth_client.post(
        "/api/v1/auth/refresh",
        headers={CSRF_HEADER_NAME: "csrf-test"},
    )
    assert exp_res.status_code == 401
    assert exp_res.json()["detail"]["error_code"] == "TOKEN_EXPIRED"

    # Gửi nhầm access token vào cookie refresh_token
    access_as_refresh = create_access_token(subject=1)
    auth_client.cookies.set("refresh_token", access_as_refresh)
    invalid_res = auth_client.post(
        "/api/v1/auth/refresh",
        headers={CSRF_HEADER_NAME: "csrf-test"},
    )
    assert invalid_res.status_code == 401
    assert invalid_res.json()["detail"]["error_code"] == "INVALID_TOKEN"

    # Refresh token hợp lệ nhưng tài khoản không tồn tại
    ghost_refresh = create_refresh_token(subject=999999)
    auth_client.cookies.set("refresh_token", ghost_refresh)
    ghost_res = auth_client.post(
        "/api/v1/auth/refresh",
        headers={CSRF_HEADER_NAME: "csrf-test"},
    )
    assert ghost_res.status_code == 401
    assert ghost_res.json()["detail"]["error_code"] == "INVALID_TOKEN"

    # Xác nhận DB chỉ lưu chuỗi băm Argon2id, không lưu mật khẩu thô
    auth_client.cookies.clear()
    reg_res, _ = _register_and_login(auth_client, email="dbcheck@example.com")
    user_id = reg_res.json()["id"]

    # Refresh token cũ không mang sid vẫn khởi tạo session mới hợp lệ
    legacy_refresh = create_refresh_token(subject=user_id)
    with TestClient(app, base_url="https://testserver") as legacy_client:
        legacy_client.cookies.set("refresh_token", legacy_refresh)
        legacy_client.cookies.set(CSRF_COOKIE_NAME, "csrf-legacy")
        leg_res = legacy_client.post(
            "/api/v1/auth/refresh",
            headers={CSRF_HEADER_NAME: "csrf-legacy"},
        )
        assert leg_res.status_code == 200
    override_fn = app.dependency_overrides[get_db]
    db_gen = override_fn()
    db_sess = next(db_gen)
    try:
        user_row = db_sess.query(User).filter(User.id == user_id).first()
        assert user_row is not None
        assert user_row.password_hash.startswith("$argon2id$")

        # Phiên phụ huynh quá hạn 12 giờ -> /me và /refresh đều từ chối 401
        sess_row = (
            db_sess.query(AuthSession)
            .filter(AuthSession.user_id == user_id)
            .first()
        )
        assert sess_row is not None
        sess_row.expires_at = datetime.now(UTC).replace(
            tzinfo=None
        ) - timedelta(seconds=5)
        db_sess.commit()
    finally:
        db_gen.close()

    expired_session_me = auth_client.get("/api/v1/auth/me")
    assert expired_session_me.status_code == 401
    assert expired_session_me.json()["detail"]["error_code"] == (
        "SESSION_REVOKED"
    )
    csrf_exp = auth_client.cookies.get(CSRF_COOKIE_NAME) or ""
    expired_session_ref = auth_client.post(
        "/api/v1/auth/refresh",
        headers={CSRF_HEADER_NAME: csrf_exp},
    )
    assert expired_session_ref.status_code == 401


def test_ip_rate_limit_distinct_emails_and_slowapi(
    auth_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Kiểm tra giới hạn tốc độ theo IP (email khác nhau -> 429 & slowapi)."""
    _register_and_login(auth_client, email="real_ip_test@example.com")

    # 5 lần sai với 5 email khác nhau từ cùng 1 IP -> 401
    attacker_ip = "198.51.100.42"
    for idx in range(5):
        res = auth_client.post(
            "/api/v1/auth/login",
            json={"email": f"spray{idx}@example.com", "password": "Wrong!"},
            headers={"X-Forwarded-For": attacker_ip},
        )
        assert res.status_code == 401

    # Email thứ 6 từ cùng IP -> bị khóa IP 429
    blocked_6th = auth_client.post(
        "/api/v1/auth/login",
        json={"email": "spray6@example.com", "password": "Wrong!"},
        headers={"X-Forwarded-For": attacker_ip},
    )
    assert blocked_6th.status_code == 429
    assert blocked_6th.json()["detail"]["error_code"] == "IP_RATE_LIMITED"
    assert int(blocked_6th.headers["Retry-After"]) > 0

    # IP khác không bị ảnh hưởng
    other_ip_res = auth_client.post(
        "/api/v1/auth/login",
        json={
            "email": "real_ip_test@example.com",
            "password": "StrongPass123!",
        },
        headers={"X-Forwarded-For": "198.51.100.99"},
    )
    assert other_ip_res.status_code == 200

    # Đăng nhập thành công tài khoản riêng không reset IP đã thử email khác
    _register_and_login(auth_client, email="attacker_own@example.com")
    ip_mixed = "203.0.113.77"
    for idx in range(4):
        assert (
            auth_client.post(
                "/api/v1/auth/login",
                json={"email": f"v{idx}@example.com", "password": "Wrong!"},
                headers={"X-Forwarded-For": ip_mixed},
            ).status_code
            == 401
        )
    assert (
        auth_client.post(
            "/api/v1/auth/login",
            json={
                "email": "attacker_own@example.com",
                "password": "StrongPass123!",
            },
            headers={"X-Forwarded-For": ip_mixed},
        ).status_code
        == 200
    )
    assert (
        auth_client.post(
            "/api/v1/auth/login",
            json={"email": "v4@example.com", "password": "Wrong!"},
            headers={"X-Forwarded-For": ip_mixed},
        ).status_code
        == 401
    )
    assert (
        auth_client.post(
            "/api/v1/auth/login",
            json={"email": "v5@example.com", "password": "Wrong!"},
            headers={"X-Forwarded-For": ip_mixed},
        ).status_code
        == 429
    )

    # Kiểm tra slowapi IP burst limit (vượt 20 req/phút kể cả đăng nhập đúng)
    login_rate_limiter.clear()
    burst_ip = "203.0.113.88"
    for _ in range(20):
        ok_burst = auth_client.post(
            "/api/v1/auth/login",
            json={
                "email": "real_ip_test@example.com",
                "password": "StrongPass123!",
            },
            headers={"X-Forwarded-For": burst_ip},
        )
        assert ok_burst.status_code == 200
    slowapi_blocked = auth_client.post(
        "/api/v1/auth/login",
        json={
            "email": "real_ip_test@example.com",
            "password": "StrongPass123!",
        },
        headers={"X-Forwarded-For": burst_ip},
    )
    assert slowapi_blocked.status_code == 429
    assert slowapi_blocked.json()["detail"]["error_code"] == "IP_RATE_LIMITED"
    monkeypatch.undo()


def test_csrf_protection_and_auto_cookie_secure(
    auth_client: TestClient,
) -> None:
    """Kiểm tra chống CSRF (X-CSRF-Token + Origin/Referer) & COOKIE_SECURE."""
    _, login_res = _register_and_login(auth_client, email="csrf@example.com")
    access_token = login_res.json()["access_token"]
    csrf_token = auth_client.cookies.get(CSRF_COOKIE_NAME) or ""
    assert csrf_token

    # 1. Thao tác ghi dùng Cookie thiếu hoặc sai X-CSRF-Token -> 403
    no_csrf = auth_client.post(
        "/api/v1/policy/children",
        json={"name": "Be CSRF", "age": 9},
    )
    assert no_csrf.status_code == 403
    assert no_csrf.json()["detail"]["error_code"] == "CSRF_VALIDATION_FAILED"

    bad_csrf = auth_client.post(
        "/api/v1/policy/children",
        json={"name": "Be CSRF", "age": 9},
        headers={CSRF_HEADER_NAME: "wrong-token"},
    )
    assert bad_csrf.status_code == 403

    # 2. Cross-site Origin hoặc Referer -> 403 CSRF_ORIGIN_MISMATCH
    bad_origin = auth_client.post(
        "/api/v1/policy/children",
        json={"name": "Be CSRF", "age": 9},
        headers={
            CSRF_HEADER_NAME: csrf_token,
            "Origin": "https://evil.example",
        },
    )
    assert bad_origin.status_code == 403
    assert bad_origin.json()["detail"]["error_code"] == "CSRF_ORIGIN_MISMATCH"

    null_origin = auth_client.post(
        "/api/v1/policy/children",
        json={"name": "Be CSRF", "age": 9},
        headers={
            CSRF_HEADER_NAME: csrf_token,
            "Origin": "null",
        },
    )
    assert null_origin.status_code == 403

    bad_referer = auth_client.post(
        "/api/v1/policy/children",
        json={"name": "Be CSRF", "age": 9},
        headers={
            CSRF_HEADER_NAME: csrf_token,
            "Referer": "https://evil.example/attack.html",
        },
    )
    assert bad_referer.status_code == 403

    # 3. Same-origin (kèm cổng mặc định :443 / CORS) + X-CSRF-Token -> 201
    valid_cookie_write = auth_client.post(
        "/api/v1/policy/children",
        json={"name": "Be Hop Le", "age": 9},
        headers={
            CSRF_HEADER_NAME: csrf_token,
            "Origin": "https://testserver:443",
        },
    )
    assert valid_cookie_write.status_code == 201

    cors_origin_write = auth_client.post(
        "/api/v1/policy/children",
        json={"name": "Be CORS", "age": 9},
        headers={
            CSRF_HEADER_NAME: csrf_token,
            "Origin": "http://127.0.0.1:8000",
        },
    )
    assert cors_origin_write.status_code == 201

    bad_scheme_origin = auth_client.post(
        "/api/v1/policy/children",
        json={"name": "Be Bad Scheme", "age": 9},
        headers={
            CSRF_HEADER_NAME: csrf_token,
            "Origin": "ftp://testserver",
        },
    )
    assert bad_scheme_origin.status_code == 403

    # Kiểm tra các nhánh phụ trợ của is_same_origin_request / cookie_secure
    assert resolve_cookie_secure(None) is False
    req_url_fallback = SimpleNamespace(
        headers={"origin": "http://fallback.local:80"},
        url=SimpleNamespace(scheme="http", netloc="fallback.local"),
    )
    assert is_same_origin_request(req_url_fallback)  # type: ignore[arg-type]

    # 4. Bearer-only API client không cần X-CSRF-Token vẫn hoạt động
    with TestClient(app, base_url="https://testserver") as bearer_client:
        bearer_write = bearer_client.post(
            "/api/v1/policy/children",
            json={"name": "Be Bearer", "age": 10},
            headers={"Authorization": f"Bearer {access_token}"},
        )
        assert bearer_write.status_code == 201

        # Logout bằng Bearer thu hồi cả cookie/session
        bearer_logout = bearer_client.post(
            "/api/v1/auth/logout",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        assert bearer_logout.status_code == 200

    # 5. COOKIE_SECURE='auto' bỏ Secure khi chạy HTTP LAN thường
    with TestClient(app, base_url="http://192.168.1.50:8000") as http_client:
        http_login = http_client.post(
            "/api/v1/auth/login",
            json={"email": "csrf@example.com", "password": "StrongPass123!"},
        )
        assert http_login.status_code == 200
        for hdr in http_login.headers.get_list("set-cookie"):
            assert "; secure" not in hdr.lower()

        https_proxy_login = http_client.post(
            "/api/v1/auth/login",
            json={"email": "csrf@example.com", "password": "StrongPass123!"},
            headers={"X-Forwarded-Proto": "https"},
        )
        assert https_proxy_login.status_code == 200
        for hdr in https_proxy_login.headers.get_list("set-cookie"):
            assert "; secure" in hdr.lower()


def test_logout_bearer_plus_cookie_and_duplicate_jti(
    auth_client: TestClient,
) -> None:
    """Logout gửi kèm Bearer + Cookie không lỗi 500 IntegrityError."""
    _, login_res = _register_and_login(
        auth_client, email="dual.logout@example.com"
    )
    access_token = login_res.json()["access_token"]
    csrf_token = auth_client.cookies.get(CSRF_COOKIE_NAME) or ""
    assert csrf_token

    res = auth_client.post(
        "/api/v1/auth/logout",
        headers={
            "Authorization": f"Bearer {access_token}",
            CSRF_HEADER_NAME: csrf_token,
        },
    )
    assert res.status_code == 200
    assert (
        auth_client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {access_token}"},
        ).status_code
        == 401
    )

    db_gen = app.dependency_overrides[get_db]()
    db: Session = next(db_gen)
    try:
        _revoke_jti(db, None)
        _revoke_jti(db, "dup-pending-jti")
        _revoke_jti(db, "dup-pending-jti")
        db.commit()
        assert (
            db.query(RevokedToken)
            .filter(RevokedToken.jti == "dup-pending-jti")
            .count()
            == 1
        )
    finally:
        db_gen.close()


def test_config_rejects_placeholder_secret_and_proxy_spoofing() -> None:
    """Chặn SECRET_KEY CHANGE_ME_* và chặn giả mạo header Proxy."""
    with pytest.raises(ValidationError, match="strong random"):
        Settings(SECRET_KEY="CHANGE_ME_dev_only_secret_12345")

    public_req: Any = SimpleNamespace(
        client=SimpleNamespace(host="198.51.100.50"),
        headers={
            "x-real-ip": "10.0.0.1",
            "x-forwarded-for": "10.0.0.2",
            "x-forwarded-proto": "https",
            "x-forwarded-host": "evil.example",
            "host": "app.local",
            "origin": "https://evil.example",
        },
        url=SimpleNamespace(scheme="http", netloc="app.local"),
    )
    assert extract_client_ip(public_req) == "198.51.100.50"
    assert is_https_request(public_req) is False
    assert is_same_origin_request(public_req) is False

    public_same_origin: Any = SimpleNamespace(
        client=SimpleNamespace(host="198.51.100.50"),
        headers={
            "x-forwarded-proto": "https",
            "x-forwarded-host": "evil.example",
            "host": "app.local",
            "origin": "http://app.local",
        },
        url=SimpleNamespace(scheme="http", netloc="app.local"),
    )
    assert is_same_origin_request(public_same_origin) is True

    proxy_blank_proto: Any = SimpleNamespace(
        client=SimpleNamespace(host="127.0.0.1"),
        headers={
            "x-forwarded-proto": "   ",
            "x-forwarded-host": "proxy.local",
            "origin": "http://proxy.local",
        },
        url=SimpleNamespace(scheme="http", netloc="fallback.local"),
    )
    assert is_https_request(proxy_blank_proto) is False
    assert is_same_origin_request(proxy_blank_proto) is True

    no_host_req: Any = SimpleNamespace(
        client=None,
        headers={"origin": "http://onlyurl.local"},
        url=SimpleNamespace(scheme="http", netloc="onlyurl.local"),
    )
    assert is_same_origin_request(no_host_req) is True


def test_rate_limiter_pruning_and_memory_cap() -> None:
    """Dọn khóa quá hạn và giới hạn số key trong LoginRateLimiter."""
    clock_now = {"t": 100.0}
    lim = LoginRateLimiter(
        max_attempts=2,
        lockout_seconds=60,
        ip_max_attempts=2,
        clock=lambda: clock_now["t"],
        max_tracked_keys=2,
    )
    for _ in range(2):
        lim.record_failure("exp1@ogk.vn", ip_address="1.1.1.1")
        lim.record_failure("exp2@ogk.vn", ip_address="2.2.2.2")

    clock_now["t"] = 200.0
    lim.record_failure("new1@ogk.vn", ip_address="3.3.3.3")
    assert "exp1@ogk.vn" not in lim._attempts
    assert "1.1.1.1" not in lim._ip_attempts

    lim.record_failure("new2@ogk.vn", ip_address="4.4.4.4")
    lim.record_failure("new3@ogk.vn", ip_address="5.5.5.5")
    assert len(lim._attempts) == 2
    assert len(lim._ip_attempts) == 2
    assert "new1@ogk.vn" not in lim._attempts
    assert "3.3.3.3" not in lim._ip_attempts
