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

import pytest
from fastapi.testclient import TestClient
from jose import jwt
from pydantic import ValidationError
from sqlalchemy import create_engine
from sqlalchemy import event as sa_event
from sqlalchemy.orm import Session, sessionmaker

from server.app.api.v1 import auth as auth_module
from server.app.api.v1.auth import LoginRateLimiter, login_rate_limiter
from server.app.core.config import settings
from server.app.core.security import (
    InvalidTokenError,
    TokenExpiredError,
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    verify_password,
)
from server.app.db.base import Base
from server.app.db.session import get_db, set_sqlite_pragma
from server.app.main import app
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
    assert len(set_cookie_headers) == 2

    access_header = next(
        h for h in set_cookie_headers if h.startswith("access_token=")
    )
    refresh_header = next(
        h for h in set_cookie_headers if h.startswith("refresh_token=")
    )

    for header in (access_header, refresh_header):
        lowered = header.lower()
        assert "httponly" in lowered
        assert "samesite=lax" in lowered
        assert "secure" in lowered

    assert "max-age=900" in access_header.lower()
    assert "max-age=604800" in refresh_header.lower()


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

    # 3. Làm mới token âm thầm bằng cookie refresh_token HttpOnly
    refresh_res = auth_client.post("/api/v1/auth/refresh")
    assert refresh_res.status_code == 200
    refreshed_body = refresh_res.json()
    assert refreshed_body["access_token"] != access_token
    assert refreshed_body["expires_in"] == 900

    # 4. Đăng xuất xóa cookie phiên đăng nhập
    logout_res = auth_client.post("/api/v1/auth/logout")
    assert logout_res.status_code == 200
    assert logout_res.json()["message"] == "Đăng xuất thành công."

    after_logout_me = auth_client.get("/api/v1/auth/me")
    assert after_logout_me.status_code == 401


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
    exp_res = auth_client.post("/api/v1/auth/refresh")
    assert exp_res.status_code == 401
    assert exp_res.json()["detail"]["error_code"] == "TOKEN_EXPIRED"

    # Gửi nhầm access token vào cookie refresh_token
    access_as_refresh = create_access_token(subject=1)
    auth_client.cookies.set("refresh_token", access_as_refresh)
    invalid_res = auth_client.post("/api/v1/auth/refresh")
    assert invalid_res.status_code == 401
    assert invalid_res.json()["detail"]["error_code"] == "INVALID_TOKEN"

    # Refresh token hợp lệ nhưng tài khoản không tồn tại
    ghost_refresh = create_refresh_token(subject=999999)
    auth_client.cookies.set("refresh_token", ghost_refresh)
    ghost_res = auth_client.post("/api/v1/auth/refresh")
    assert ghost_res.status_code == 401
    assert ghost_res.json()["detail"]["error_code"] == "INVALID_TOKEN"

    # Xác nhận DB chỉ lưu chuỗi băm Argon2id, không lưu mật khẩu thô
    reg_res, _ = _register_and_login(auth_client, email="dbcheck@example.com")
    user_id = reg_res.json()["id"]
    override_fn = app.dependency_overrides[get_db]
    db_gen = override_fn()
    db_sess = next(db_gen)
    try:
        user_row = db_sess.query(User).filter(User.id == user_id).first()
        assert user_row is not None
        assert user_row.password_hash.startswith("$argon2id$")
    finally:
        db_gen.close()
