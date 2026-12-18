"""
Kiểm thử QA cho [Bước 1b] (13/12/2026 — TV1 Thức, F5):
- Chuẩn hóa & kiểm định SPKI pin SHA-256 (base64, hex, danh sách, khử trùng).
- Lưu/nạp server_spki_pin, ca_bundle_path, tls_pin_mode, verify_tls qua
  AES-256-GCM + DPAPI / OGK_MASTER_KEY & ghi đè biến môi trường OGK_*.
- Lý giải fail_mode & biên offline_max_days (fail_open / fail_closed).
- Ghép nối resolve_tls_config_for_agent (agent/service.py, TV1)
  tới Live Uvicorn HTTPS dùng Local Lab CA (đúng pin PASS, sai pin bị chặn).
- CLI `agent.service --configure-url --spki-pin --ca-bundle` và bootstrap().
"""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import socket
import threading
from typing import Any

import pytest
import uvicorn

from agent.comm.tls_pinning import (
    LETS_ENCRYPT_ISRG_ROOT_X1_SPKI,
    LETS_ENCRYPT_ROOT_SPKI_PINS,
    CertificatePinningError,
    TlsPinningConfig,
    build_pinned_requests_session,
    build_ssl_context,
)
from agent.core.config import (
    AESGCM_DPAPI_PREFIX,
    AESGCM_ENV_PREFIX,
    DEFAULT_TLS_PIN_MODE,
    ENV_CA_BUNDLE,
    ENV_MASTER_KEY,
    ENV_SERVER_SPKI_PIN,
    ENV_TLS_PIN_MODE,
    ENV_TLS_SPKI_PINS,
    ENV_VERIFY_TLS,
    FAIL_MODE_RATIONALE,
    AgentConfig,
    AgentConfigManager,
    _coerce_bool_option,
    normalize_spki_pin_value,
    parse_spki_pins,
)
from agent.service import (
    AgentServiceCoordinator,
    main as service_main,
    resolve_tls_config_for_agent,
)
from server.app.core.config import Settings as ServerSettings
from server.app.core.tls import (
    build_uvicorn_tls_kwargs,
    generate_local_lab_ca_bundle,
)
from server.app.main import app


def test_spki_pin_normalization_bool_coercion_and_fail_mode_policy() -> None:
    """Kiểm định chuẩn hóa SPKI pin, boolean & logic offline_max_days."""
    raw_digest = bytes(range(32))
    expected_pin = "sha256/" + base64.b64encode(raw_digest).decode("ascii")
    hex_digest = raw_digest.hex()

    assert normalize_spki_pin_value(f"  {expected_pin}  ") == expected_pin
    assert normalize_spki_pin_value(f"sha256:{hex_digest}") == expected_pin
    assert normalize_spki_pin_value(hex_digest.upper()) == expected_pin

    for bad_pin in (
        "sha256/!!!not-base64!!!",
        "sha256/" + base64.b64encode(b"short").decode("ascii"),
        "md5/abc123",
        "z" * 64,
        "",
    ):
        with pytest.raises(ValueError, match="SPKI"):
            normalize_spki_pin_value(bad_pin)

    assert parse_spki_pins(None) == ()
    assert parse_spki_pins("  ,  ") == ()
    assert parse_spki_pins(
        f"{expected_pin}, {hex_digest}, , {LETS_ENCRYPT_ISRG_ROOT_X1_SPKI}"
    ) == (expected_pin, LETS_ENCRYPT_ISRG_ROOT_X1_SPKI)

    assert _coerce_bool_option(True, "verify_tls") is True
    assert _coerce_bool_option(False, "verify_tls") is False
    for truthy in ("true", "1", "YES", " on "):
        assert _coerce_bool_option(truthy, "verify_tls") is True
    for falsy in ("false", "0", "NO", " off "):
        assert _coerce_bool_option(falsy, "verify_tls") is False
    for bad_bool in ("maybe", "", 123):
        with pytest.raises(ValueError, match="boolean"):
            _coerce_bool_option(bad_bool, "verify_tls")

    with pytest.raises(ValueError, match="tls_pin_mode"):
        AgentConfig(tls_pin_mode="insecure_mode")

    default_cfg = AgentConfig()
    assert default_cfg.server_spki_pin is None
    assert default_cfg.server_spki_pins == ()
    assert default_cfg.ca_bundle_path is None
    assert default_cfg.tls_pin_mode == DEFAULT_TLS_PIN_MODE
    assert default_cfg.verify_tls is True
    assert default_cfg.has_tls_pinning_settings is False
    assert default_cfg.fail_mode_rationale == FAIL_MODE_RATIONALE["fail_open"]
    assert default_cfg.to_tls_env_overrides() == {
        ENV_VERIFY_TLS: "true",
        ENV_TLS_PIN_MODE: "ca_or_peer",
    }

    closed_cfg = AgentConfig(
        server_url="https://ogk.example.com",
        fail_mode="fail_closed",
        offline_max_days=3,
        server_spki_pin=f" {expected_pin} , {hex_digest} ",
        ca_bundle_path="  /etc/ogk/ca.pem  ",
        tls_pin_mode="strict_peer",
        verify_tls="true",  # type: ignore[arg-type]
    )
    assert closed_cfg.server_spki_pin == expected_pin
    assert closed_cfg.ca_bundle_path == "/etc/ogk/ca.pem"
    assert closed_cfg.has_tls_pinning_settings is True
    assert closed_cfg.fail_mode_rationale == (
        FAIL_MODE_RATIONALE["fail_closed"]
    )
    assert closed_cfg.to_tls_env_overrides() == {
        ENV_VERIFY_TLS: "true",
        ENV_TLS_PIN_MODE: "strict_peer",
        ENV_CA_BUNDLE: "/etc/ogk/ca.pem",
        ENV_TLS_SPKI_PINS: expected_pin,
    }

    # Biên thời hạn offline_max_days = 3 (259200 giây)
    assert closed_cfg.is_offline_policy_expired(None, 1_000_000.0) is False
    assert closed_cfg.is_offline_policy_expired(1000.0, 1000.0 + 259200.0) is (
        False
    )
    assert closed_cfg.is_offline_policy_expired(1000.0, 1000.0 + 259201.0) is (
        True
    )
    assert closed_cfg.is_offline_policy_expired(5000.0, 1000.0) is False

    blank_cfg = AgentConfig(server_spki_pin="   ", ca_bundle_path="   ")
    assert blank_cfg.server_spki_pin is None
    assert blank_cfg.ca_bundle_path is None


def test_config_manager_persists_tls_pin_and_env_precedence(
    tmp_path: Path,
) -> None:
    """Lưu/nạp AES-GCM + DPAPI & ưu tiên biến môi trường TLS pin."""
    cfg_path = tmp_path / "config.json"
    env_map: dict[str, str] = {}
    mgr = AgentConfigManager(
        cfg_path,
        protect_fn=lambda data: b"DP:" + data[::-1],
        unprotect_fn=lambda data: data[3:][::-1],
        env=env_map,
    )

    pin_a = LETS_ENCRYPT_ROOT_SPKI_PINS[0]
    pin_b = LETS_ENCRYPT_ROOT_SPKI_PINS[1]
    mgr.save(
        AgentConfig(
            server_url="https://cloud.ogk.example",
            device_id="dev_1b",
            access_token="secret_access_1b",
            hmac_secret="secret_hmac_1b",
            fail_mode="fail_closed",
            offline_max_days=5,
            server_spki_pin=pin_a,
            ca_bundle_path="/opt/ogk/ca.pem",
            tls_pin_mode="strict_peer",
            verify_tls=True,
        )
    )
    raw_disk = cfg_path.read_text(encoding="utf-8")
    assert "secret_access_1b" not in raw_disk
    assert "secret_hmac_1b" not in raw_disk
    assert AESGCM_DPAPI_PREFIX in raw_disk
    disk_json = json.loads(raw_disk)
    assert disk_json["server_spki_pin"] == pin_a
    assert disk_json["ca_bundle_path"] == "/opt/ogk/ca.pem"
    assert disk_json["tls_pin_mode"] == "strict_peer"
    assert disk_json["verify_tls"] is True

    # OGK_TLS_SPKI_PINS làm fallback khi OGK_SERVER_SPKI_PIN trống
    env_map[ENV_TLS_SPKI_PINS] = pin_b
    assert mgr.load().server_spki_pins == (pin_b,)

    # OGK_SERVER_SPKI_PIN ưu tiên cao hơn OGK_TLS_SPKI_PINS
    env_map[ENV_SERVER_SPKI_PIN] = f"{pin_a},{pin_b}"
    env_map[ENV_CA_BUNDLE] = "/tmp/override_ca.pem"
    env_map[ENV_TLS_PIN_MODE] = "ca_or_peer"
    env_map[ENV_VERIFY_TLS] = "false"
    overridden = mgr.load()
    assert overridden.server_spki_pins == (pin_a, pin_b)
    assert overridden.ca_bundle_path == "/tmp/override_ca.pem"
    assert overridden.tls_pin_mode == "ca_or_peer"
    assert overridden.verify_tls is False

    # update_tokens không làm rò ENV tạm xuống config.json trên đĩa
    mgr.update_tokens(access_token="rotated_access_1b")
    env_map.clear()
    reloaded = mgr.load()
    assert reloaded.access_token == "rotated_access_1b"
    assert reloaded.server_spki_pin == pin_a
    assert reloaded.ca_bundle_path == "/opt/ogk/ca.pem"
    assert reloaded.tls_pin_mode == "strict_peer"
    assert reloaded.verify_tls is True

    # Mã hóa bằng OGK_MASTER_KEY vẫn lưu trọn trường TLS
    env_map[ENV_MASTER_KEY] = os.urandom(32).hex()
    env_cfg_path = tmp_path / "env_config.json"
    env_mgr = AgentConfigManager(env_cfg_path, env=env_map)
    env_mgr.save(
        AgentConfig(
            server_url="https://cloud.ogk.example",
            access_token="env_tok",
            server_spki_pin=pin_b,
        )
    )
    assert AESGCM_ENV_PREFIX in env_cfg_path.read_text(encoding="utf-8")
    assert env_mgr.load().server_spki_pins == (pin_b,)


def test_tls_pinning_from_agent_config_live_https_and_cli(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Kiểm thử end-to-end pin SPKI từ config.json tới Live Uvicorn TLS."""
    cert_info = generate_local_lab_ca_bundle(tmp_path / "certs")
    ca_path = cert_info["ca_cert_path"]
    ca_pin = cert_info["ca_spki_pin"]
    leaf_pin = cert_info["leaf_spki_pin"]
    wrong_pin = "sha256/" + base64.b64encode(b"\x01" * 32).decode("ascii")

    # Ưu tiên resolve_tls_config_for_agent
    explicit = TlsPinningConfig(verify_tls=False)
    assert resolve_tls_config_for_agent(tls_config=explicit) is explicit
    assert resolve_tls_config_for_agent(verify_tls=False).verify_tls is False
    assert (
        resolve_tls_config_for_agent(AgentConfig(), env={}).pinned_spki_sha256
        == LETS_ENCRYPT_ROOT_SPKI_PINS
    )

    lab_cfg = AgentConfig(
        server_url="https://localhost:8443",
        server_spki_pin=leaf_pin,
        ca_bundle_path=ca_path,
        tls_pin_mode="strict_peer",
        verify_tls=True,
    )
    resolved_lab = resolve_tls_config_for_agent(lab_cfg)
    assert resolved_lab.pinned_spki_sha256 == (leaf_pin,)
    assert resolved_lab.ca_bundle_path == ca_path
    assert resolved_lab.pin_mode == "strict_peer"

    # Khởi chạy Live Uvicorn HTTPS dùng chứng chỉ Local Lab CA
    tls_kwargs = build_uvicorn_tls_kwargs(
        ServerSettings(
            SSL_CERTFILE=cert_info["fullchain_path"],
            SSL_KEYFILE=cert_info["server_key_path"],
            SSL_CA_CERTS=ca_path,
            TLS_MIN_VERSION="TLSv1.2",
        )
    )
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        sock.listen(16)
        port = sock.getsockname()[1]
        srv = uvicorn.Server(
            uvicorn.Config(
                app,
                host="127.0.0.1",
                port=port,
                log_level="critical",
                **tls_kwargs,
            )
        )
        thread = threading.Thread(
            target=srv.run, kwargs={"sockets": [sock]}, daemon=True
        )
        thread.start()
        try:
            url = f"https://localhost:{port}/health"
            with build_pinned_requests_session(resolved_lab) as sess:
                resp = sess.get(url, timeout=5.0)
            assert resp.status_code == 200

            bad_cfg = AgentConfig(
                server_url=f"https://localhost:{port}",
                server_spki_pin=wrong_pin,
                ca_bundle_path=ca_path,
                tls_pin_mode="strict_peer",
            )
            bad_ctx = build_ssl_context(resolve_tls_config_for_agent(bad_cfg))
            with pytest.raises(CertificatePinningError):
                with socket.create_connection(
                    ("127.0.0.1", port), timeout=2.0
                ) as raw_tcp:
                    bad_ctx.wrap_socket(raw_tcp, server_hostname="localhost")

            # CLI --configure-url lưu kèm --spki-pin & --ca-bundle
            data_dir = tmp_path / "agent_data"
            monkeypatch.setenv(ENV_MASTER_KEY, os.urandom(32).hex())
            rc = service_main(
                [
                    "--configure-url",
                    f"https://localhost:{port}",
                    "--spki-pin",
                    ca_pin,
                    "--ca-bundle",
                    ca_path,
                    "--data-dir",
                    str(data_dir),
                ]
            )
            assert rc == 0

            # Coordinator bootstrap tự nạp TLS pinning từ config.json
            coord = AgentServiceCoordinator(
                data_dir=data_dir,
                acl_applier=lambda _p: None,
                manage_dns_proxy=False,
                manage_comm=False,
            )
            loaded_cfg = coord.bootstrap()
            assert loaded_cfg.server_spki_pins == (ca_pin,)
            assert coord._tls_config.pinned_spki_sha256 == (ca_pin,)
            assert coord._tls_config.ca_bundle_path == ca_path
            assert coord.sync_cloud_health() is True

            # CLI --pair sử dụng resolve_tls_config_for_agent
            captured_pair: dict[str, Any] = {}

            class _FakeEnroll:
                def __init__(
                    self, _mgr: Any, *, tls_config: TlsPinningConfig
                ) -> None:
                    captured_pair["tls"] = tls_config

                def pair(self, _pin: str, *, server_url: Any = None) -> Any:
                    return type(
                        "_Res",
                        (),
                        {
                            "device_id": "dev_p",
                            "child_id": 1,
                            "server_url": server_url or f"https://x:{port}",
                        },
                    )()

            monkeypatch.setattr("agent.service.EnrollClient", _FakeEnroll)
            assert (
                service_main(
                    ["--pair", "12345678", "--data-dir", str(data_dir)]
                )
                == 0
            )
            assert captured_pair["tls"].pinned_spki_sha256 == (ca_pin,)
        finally:
            srv.should_exit = True
            thread.join(timeout=5.0)
