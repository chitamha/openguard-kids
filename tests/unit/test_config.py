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
import runpy
import socket
import sys
import threading
from pathlib import Path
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
    resolve_tls_config_for_agent,
)
from agent.service import (
    main as service_main,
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

    blank_cfg = AgentConfig(
        server_spki_pin="   ",
        ca_bundle_path="   ",
        fail_mode="fail-closed",
        uninstall_recovery_hash="   ",
    )
    assert blank_cfg.server_spki_pin is None
    assert blank_cfg.ca_bundle_path is None
    assert blank_cfg.fail_mode == "fail_closed"
    assert blank_cfg.uninstall_recovery_hash is None
    assert AgentConfig(fail_mode="fail-open").fail_mode == "fail_open"

    # Đảm bảo agent.core re-export đầy đủ biểu tượng Bước 1b
    import agent.core as core_pkg

    for sym in (
        "DEFAULT_TLS_PIN_MODE",
        "ENV_CA_BUNDLE",
        "ENV_SERVER_SPKI_PIN",
        "ENV_TLS_PIN_MODE",
        "ENV_TLS_SPKI_PINS",
        "ENV_VERIFY_TLS",
        "FAIL_MODE_RATIONALE",
        "RECOVERY_HASH_PREFIX",
        "VALID_TLS_PIN_MODES",
        "hash_uninstall_recovery_code",
        "normalize_spki_pin_value",
        "parse_spki_pins",
        "verify_uninstall_recovery_code",
    ):
        assert hasattr(core_pkg, sym)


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
            with (
                pytest.raises(CertificatePinningError),
                socket.create_connection(
                    ("127.0.0.1", port), timeout=2.0
                ) as raw_tcp,
            ):
                bad_ctx.wrap_socket(raw_tcp, server_hostname="localhost")

            # CLI --configure-url lưu kèm --spki-pin, --ca-bundle,
            # --recovery-code và luôn gọi apply_directory_acl
            data_dir = tmp_path / "agent_data"
            acl_hits: list[Path] = []
            monkeypatch.setattr(
                "agent.service.apply_directory_acl",
                lambda p: acl_hits.append(Path(p)),
            )
            monkeypatch.setenv(ENV_MASTER_KEY, os.urandom(32).hex())
            rc = service_main(
                [
                    "--configure-url",
                    f"https://localhost:{port}",
                    "--spki-pin",
                    ca_pin,
                    "--ca-bundle",
                    ca_path,
                    "--recovery-code",
                    "SafeRecover#2026",
                    "--data-dir",
                    str(data_dir),
                ]
            )
            assert rc == 0
            assert acl_hits and acl_hits[-1] == data_dir

            # sync_cloud_health() trước bootstrap() vẫn nạp đúng TLS từ config
            coord_pre = AgentServiceCoordinator(
                data_dir=data_dir,
                acl_applier=lambda _p: None,
                manage_dns_proxy=False,
                manage_comm=False,
            )
            assert coord_pre.sync_cloud_health() is True
            assert coord_pre._tls_config.pinned_spki_sha256 == (ca_pin,)

            # Nhánh fallback verify_tls=False truyền verify=False
            captured_verify: list[Any] = []

            def _fake_def_get(_u: str, **kw: Any) -> Any:
                captured_verify.append(kw.get("verify"))
                return type("_R", (), {"status_code": 200})()

            def _fake_def_post(_u: str, **kw: Any) -> Any:
                captured_verify.append(kw.get("verify"))
                return type("_R", (), {"status_code": 201})()

            monkeypatch.setattr(
                "agent.service._DEFAULT_REQUESTS_GET", _fake_def_get
            )
            monkeypatch.setattr(
                "agent.service._DEFAULT_REQUESTS_POST", _fake_def_post
            )
            coord_nv = AgentServiceCoordinator(
                data_dir=tmp_path / "nv",
                tls_config=TlsPinningConfig(verify_tls=False),
                acl_applier=lambda _p: None,
                manage_dns_proxy=False,
                manage_comm=False,
            )
            nv_cfg = AgentConfig(
                server_url="https://example.com", verify_tls=False
            )
            coord_nv._probe_health_response(nv_cfg, "https://example.com/h")
            coord_nv._post_child_request_http(
                nv_cfg, "https://example.com/r", {}, {}
            )
            assert captured_verify == [False, False]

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

            # fail_closed khóa bám dính: 1 event, 1 popup NT4, re-lock cooldown
            mono_box = {"now": 10.0}
            fc_locks: list[int] = []
            fc_dir = tmp_path / "fc_sticky"
            fc_mgr = AgentConfigManager(
                fc_dir / "config.json",
                protect_fn=lambda d: d,
                unprotect_fn=lambda d: d,
                env={},
            )
            fc_mgr.save(
                AgentConfig(
                    server_url="https://offline.local",
                    fail_mode="fail-closed",
                    offline_max_days=1,
                )
            )
            from agent.enforcers.lock import ScreenLocker
            from agent.service import STATE_KEY_LAST_ONLINE_UTC
            from agent.storage.local_cache import LocalCache

            fc_cache = LocalCache(fc_dir / "agent.db")
            fc_cache.save_policy({"policy_version": 1})
            fc_cache.set_float_state(
                STATE_KEY_LAST_ONLINE_UTC, 1.0
            )

            def _fc_lock() -> bool:
                fc_locks.append(1)
                return True

            fc_coord = AgentServiceCoordinator(
                data_dir=fc_dir,
                config_manager=fc_mgr,
                cache=fc_cache,
                screen_locker=ScreenLocker(lock_fn=_fc_lock),
                http_get=lambda *_a, **_kw: (_ for _ in ()).throw(
                    OSError("down")
                ),
                acl_applier=lambda _p: None,
                manage_dns_proxy=False,
                tamper_relock_cooldown_sec=5.0,
                mono_clock=lambda: mono_box["now"],
            )
            fc_coord.bootstrap()
            assert fc_coord.sync_cloud_health() is False
            assert fc_coord.sync_cloud_health() is False
            assert len(fc_locks) == 2
            assert fc_cache.count_pending_events() == 1
            assert len(fc_coord.pipe_server._notifications) == 1
            mono_box["now"] = 20.0
            assert fc_coord.run_once()["locked"] is True
            assert len(fc_locks) == 3
            assert fc_cache.count_pending_events() == 1

            # CLI --pair giữ nguyên OGK_MASTER_KEY khi truyền --server-url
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
                    [
                        "--pair",
                        "12345678",
                        "--server-url",
                        f"https://localhost:{port}",
                        "--data-dir",
                        str(data_dir),
                    ]
                )
                == 0
            )
            assert captured_pair["tls"].pinned_spki_sha256 == (ca_pin,)
        finally:
            srv.should_exit = True
            thread.join(timeout=5.0)


def test_step1b_dpapi_last_error_acl_public_disk_ws_pin_and_app_cooldown(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Test [1B-1], [1B-2], read_public_disk_config & AppBlocker cooldown."""
    import base64
    import ctypes
    import json

    from agent.core import config as config_mod
    from agent.enforcers.app_blocker import AppBlocker, ViolationRecord
    from agent.storage.acl_manager import AclResult
    from agent.storage.local_cache import LocalCache

    # 1. _get_windll() WinDLL(use_last_error=True) & fallback None
    win_calls: list[tuple[str, bool]] = []

    class _FakeWinDLLFactory:
        def __init__(self, name: str, *, use_last_error: bool = False) -> None:
            win_calls.append((name, use_last_error))

    monkeypatch.setattr(
        ctypes, "WinDLL", _FakeWinDLLFactory, raising=False
    )
    libs = config_mod._get_windll()
    assert libs is not None
    assert libs._use_ctypes_last_error is True
    assert win_calls == [
        ("crypt32", True),
        ("kernel32", True),
    ]
    monkeypatch.setattr(ctypes, "WinDLL", None, raising=False)
    assert config_mod._get_windll() is None

    # 1b. dpapi_protect / dpapi_unprotect with optional entropy & default ACL
    from agent.storage.acl_manager import apply_directory_acl

    seen_entropy: list[bool] = []

    class _EntCrypt32:
        @staticmethod
        def CryptProtectData(
            _in_b: Any, _desc: Any, ent_b: Any, *_rest: Any
        ) -> int:
            seen_entropy.append(ent_b is not None)
            out_ptr = _rest[-1]._obj
            out_ptr.cbData = 1
            buf = ctypes.create_string_buffer(b"x", 1)
            out_ptr.pbData = ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))
            return 1

        @staticmethod
        def CryptUnprotectData(
            _in_b: Any, _desc: Any, ent_b: Any, *_rest: Any
        ) -> int:
            seen_entropy.append(ent_b is not None)
            out_ptr = _rest[-1]._obj
            out_ptr.cbData = 1
            buf = ctypes.create_string_buffer(b"x", 1)
            out_ptr.pbData = ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))
            return 1

    class _EntKernel32:
        @staticmethod
        def LocalFree(_p: Any) -> None:
            pass

    class _EntWinDLL:
        crypt32 = _EntCrypt32()
        kernel32 = _EntKernel32()

    assert config_mod.dpapi_protect(
        b"x", entropy=b"dyn-ent", windll=_EntWinDLL()
    ) == b"x"
    assert config_mod.dpapi_unprotect(
        b"x", entropy=b"dyn-ent", windll=_EntWinDLL()
    ) == b"x"
    assert seen_entropy == [True, True]

    def_dir = config_mod.default_data_dir()
    assert config_mod._default_acl_applier_for(
        def_dir / "config.json", os_name="nt"
    ) is apply_directory_acl
    assert config_mod._default_acl_applier_for(
        tmp_path / "config.json", os_name="nt"
    ) is None
    assert config_mod._default_acl_applier_for(
        def_dir / "config.json", os_name="posix"
    ) is None

    # 2. _clear_last_error & _format_dpapi_error with use_ctypes_last_error
    err_state = {"val": 87}
    monkeypatch.setattr(
        ctypes,
        "set_last_error",
        lambda code: err_state.__setitem__("val", code),
        raising=False,
    )
    monkeypatch.setattr(
        ctypes,
        "get_last_error",
        lambda: err_state["val"],
        raising=False,
    )

    class _UseCtypesErr:
        _use_ctypes_last_error = True

    assert "winerror=87" in config_mod._format_dpapi_error(
        "CryptUnprotectData", _UseCtypesErr()
    )
    config_mod._clear_last_error(_UseCtypesErr())
    assert err_state["val"] == 0
    assert (
        config_mod._format_dpapi_error("CryptUnprotectData", _UseCtypesErr())
        == "Win32 CryptUnprotectData failed."
    )

    # 3. read_public_disk_config(): corrupt JSON, valid fields, invalid fields
    disk_path = tmp_path / "pub" / "config.json"
    disk_mgr = AgentConfigManager(
        disk_path,
        protect_fn=lambda d: d,
        unprotect_fn=lambda d: d,
        env={"OGK_FAIL_MODE": "broken_value"},
        acl_applier=lambda p: AclResult(
            applied=False,
            target_dir=str(p),
            command=("icacls",),
            returncode=5,
            message="denied",
        ),
    )
    c_pin = "sha256/" + base64.b64encode(b"\x11" * 32).decode("ascii")
    disk_mgr.save(
        AgentConfig(
            server_url="https://disk.ogk.example",
            device_id="dev_disk_1",
            access_token="tok_a",
            fail_mode="fail_closed",
            offline_max_days=5,
            policy_timezone_offset_hours=7,
            server_spki_pin=c_pin,
            ca_bundle_path=str(tmp_path / "ca.pem"),
            tls_pin_mode="strict_peer",
            verify_tls=True,
        )
    )
    pub_cfg, pub_corrupt = disk_mgr.read_public_disk_config()
    assert pub_corrupt is False
    assert pub_cfg.server_url == "https://disk.ogk.example"
    assert pub_cfg.device_id == "dev_disk_1"
    assert pub_cfg.access_token is None
    assert pub_cfg.fail_mode == "fail_closed"
    assert pub_cfg.offline_max_days == 5
    assert pub_cfg.server_spki_pin == c_pin
    assert pub_cfg.tls_pin_mode == "strict_peer"

    # Bad top-level JSON
    disk_path.write_text("{bad", encoding="utf-8")
    _, bad_corrupt = disk_mgr.read_public_disk_config()
    assert bad_corrupt is True

    # Each public field individually invalid -> falls back safely & flags True
    disk_path.write_text(
        json.dumps(
            {
                "server_url": "ftp://bad",
                "device_id": None,
                "fail_mode": "unknown",
                "offline_max_days": 0,
                "policy_timezone_offset_hours": 99,
                "server_spki_pin": "not-a-pin",
                "ca_bundle_path": None,
                "tls_pin_mode": "bad_mode",
                "verify_tls": "maybe",
            }
        ),
        encoding="utf-8",
    )
    fb_cfg, fb_corrupt = disk_mgr.read_public_disk_config()
    assert fb_corrupt is True
    assert fb_cfg.fail_mode == "fail_open"
    assert fb_cfg.offline_max_days == 7
    assert fb_cfg.verify_tls is True

    # 4. [1B-1] _start_auxiliary_services loads config SPKI pin BEFORE WS start
    #    & [1B-2] default config_manager receives acl_applier
    ws_dir = tmp_path / "ws_pin_svc"
    ws_pin = "sha256/" + base64.b64encode(b"\x22" * 32).decode("ascii")
    ws_mgr = AgentConfigManager(
        ws_dir / "config.json",
        protect_fn=lambda d: d,
        unprotect_fn=lambda d: d,
        env={},
    )
    ws_mgr.save(
        AgentConfig(
            server_url="https://lab.ogk.local",
            device_id="dev_ws",
            access_token="tok_ws",
            refresh_token="ref_ws",
            server_spki_pin=ws_pin,
        )
    )
    started_pins: list[tuple[str, ...]] = []

    class _FakeWS:
        def __init__(self, _mgr: Any, _cb: Any, **kw: Any) -> None:
            started_pins.append(kw["tls_config"].pinned_spki_sha256)

        def start(self) -> None:
            pass

        def stop(self, timeout_sec: float = 3.0) -> None:
            pass

    monkeypatch.setattr("agent.service._ServiceWebSocketClient", _FakeWS)
    ws_coord = AgentServiceCoordinator(
        data_dir=ws_dir,
        config_manager=ws_mgr,
        cache=LocalCache(ws_dir / "agent.db"),
        acl_applier=lambda p: AclResult(
            applied=False,
            target_dir=str(p),
            command=("icacls",),
            returncode=5,
            message="denied",
        ),
        manage_dns_proxy=False,
        manage_comm=True,
    )
    ws_coord._start_auxiliary_services()
    try:
        assert started_pins == [(ws_pin,)]
        hb = ws_coord._get_heartbeat_client()
        assert hb._tls_config.pinned_spki_sha256 == (ws_pin,)
    finally:
        ws_coord._stop_auxiliary_services()

    default_coord = AgentServiceCoordinator(
        data_dir=tmp_path / "def_acl",
        acl_applier=lambda p: AclResult(
            applied=False,
            target_dir=str(p),
            command=("icacls",),
            returncode=5,
            message="denied",
        ),
        manage_dns_proxy=False,
        manage_comm=False,
    )
    assert default_coord._config_manager._acl_applier is (
        default_coord._acl_applier
    )
    default_coord.bootstrap()

    # 5. AppBlocker violation notice cooldown deduplicates popup, keeps events
    mono_box = {"now": 100.0}
    viol = ViolationRecord(
        subject="game.exe",
        sha256="e" * 64,
        pid=1234,
        timestamp="2026-12-20T00:00:00Z",
        killed=True,
    )

    class _FakeBlocker(AppBlocker):
        def scan_once(self) -> list[ViolationRecord]:
            return [viol]

    cd_dir = tmp_path / "app_cd"
    cd_cache = LocalCache(cd_dir / "agent.db")
    cd_coord = AgentServiceCoordinator(
        data_dir=cd_dir,
        cache=cd_cache,
        app_blocker=_FakeBlocker(),
        acl_applier=lambda _p: None,
        manage_dns_proxy=False,
        manage_comm=False,
        block_notice_cooldown_sec=30.0,
        mono_clock=lambda: mono_box["now"],
    )
    assert cd_coord._collect_app_violations() == 1
    assert cd_coord._collect_app_violations() == 1
    assert cd_cache.count_pending_events() == 2
    assert len(cd_coord.pipe_server._notifications) == 1
    mono_box["now"] = 140.0
    assert cd_coord._collect_app_violations() == 1
    assert len(cd_coord.pipe_server._notifications) == 2


@pytest.mark.parametrize(
    "entry", ["service.py", "tray_app.py", "installer/uninstall_auth.py"]
)
def test_agent_entrypoint_from_other_directory(
    entry: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = Path(__file__).resolve().parents[2]
    monkeypatch.chdir(tmp_path)
    paths = [p for p in sys.path if Path(p).resolve() != root]
    monkeypatch.setattr(sys, "path", paths)
    script = str(root / "agent" / entry)
    runpy.run_path(script)
    assert sys.path[0] == str(root)
    runpy.run_path(script)
    assert sys.path.count(str(root)) == 1
