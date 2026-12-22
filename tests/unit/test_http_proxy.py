"""Cross-platform unit tests achieving 100% coverage for LocalHTTPProxy."""

from __future__ import annotations

import contextlib
import datetime as dt
import select
import socket
import ssl
import sys
import tempfile
import threading
import types
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from agent.network import http_proxy as hp
from agent.network.http_proxy import (
    DEFAULT_HEADER_LIMIT,
    LocalHTTPProxy,
    UrlPathRule,
    _parse_host_port,
    _parse_request_target,
    _read_http_head,
    _rewrite_head_for_origin,
    clear_windows_system_proxy,
    generate_ephemeral_leaf_cert,
    set_windows_system_proxy,
)


def _make_test_ca() -> tuple[bytes, bytes]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "OGK-Test-CA")]
    )
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None), critical=True
        )
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    return cert_pem, key_pem


def _make_ssl_ctx_from_pem(
    cert_pem: bytes, key_pem: bytes, *, server: bool
) -> ssl.SSLContext:
    purpose = ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT
    ctx = ssl.SSLContext(purpose)
    ctx.num_tickets = 0
    with (
        tempfile.NamedTemporaryFile(delete=False, suffix=".pem") as cf,
        tempfile.NamedTemporaryFile(delete=False, suffix=".pem") as kf,
    ):
        cf.write(cert_pem)
        kf.write(key_pem)
        cpath, kpath = Path(cf.name), Path(kf.name)
    try:
        ctx.load_cert_chain(certfile=str(cpath), keyfile=str(kpath))
    finally:
        cpath.unlink(missing_ok=True)
        kpath.unlink(missing_ok=True)
    return ctx


def _make_ca_client_ctx(ca_cert_pem: bytes) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cadata=ca_cert_pem.decode("ascii"))
    return ctx


def _recv_all(sock: socket.socket) -> bytes:
    chunks: list[bytes] = []
    while True:
        data = sock.recv(4096)
        if not data:
            break
        chunks.append(data)
    return b"".join(chunks)


def test_url_path_rule_and_helpers() -> None:
    rule_wild = UrlPathRule("*.example.com", "shorts", "No shorts")
    assert not rule_wild.matches("", "/shorts")
    assert not rule_wild.matches("other.org", "/shorts")
    assert rule_wild.matches("example.com", "/shorts/abc?x=1")
    assert rule_wild.matches("sub.example.com", "/SHORTS/1")
    assert not rule_wild.matches("sub.example.com", "/watch")

    assert _parse_host_port("[::1]:8443", 443) == ("::1", 8443)
    assert _parse_host_port("[::1]", 443) == ("::1", 443)
    assert _parse_host_port("example.com:8080", 80) == ("example.com", 8080)
    assert _parse_host_port("example.com", 80) == ("example.com", 80)

    assert _parse_request_target("CONNECT", "example.com:443", {}) == (
        "example.com",
        443,
        "/",
        "example.com:443",
    )
    assert _parse_request_target(
        "GET", "http://example.com/a/b?k=v", {}
    ) == ("example.com", 80, "/a/b", "/a/b?k=v")
    assert _parse_request_target(
        "GET", "/rel/path?x=1#top", {"host": "site.test:8081"}
    ) == ("site.test", 8081, "/rel/path", "/rel/path?x=1#top")

    rewritten = _rewrite_head_for_origin(
        "GET",
        "/ok",
        "HTTP/1.1",
        [
            "Host: site.test",
            "Proxy-Connection: keep-alive",
            "Proxy-Authorization: Basic abc",
            "Connection: keep-alive",
            "Accept: text/html",
        ],
    )
    assert b"Proxy-Connection" not in rewritten
    assert b"Proxy-Authorization" not in rewritten
    assert b"Accept: text/html\r\n" in rewritten
    assert rewritten.endswith(b"Connection: close\r\n\r\n")


def test_read_http_head_edge_cases() -> None:
    a, b = socket.socketpair()
    try:
        b.sendall(b"GET / HTTP/1.1\r\n")
        b.close()
        assert _read_http_head(a) is None
    finally:
        a.close()

    c, d = socket.socketpair()
    try:
        d.settimeout(2.0)

        def _send_huge() -> None:
            d.sendall(b"A" * DEFAULT_HEADER_LIMIT)
            d.close()

        t = threading.Thread(target=_send_huge, daemon=True)
        t.start()
        assert _read_http_head(c) is None
        t.join(timeout=2.0)
    finally:
        c.close()


def test_proxy_state_setters_exemptions_and_checks() -> None:
    seen: list[str] = []

    def _boom_cb(event: Any) -> None:
        seen.append(event.subject)
        raise RuntimeError("boom")

    proxy = LocalHTTPProxy(
        url_rules=[
            UrlPathRule("video.test", "/shorts", "No shorts"),
            {"host": "social.test", "path_prefix": "/reels", "notes": ""},
            {"host": "", "path_prefix": "/ignored"},
        ],
        blacklist=["blocked.test"],
        whitelist=["safe.test"],
        quota_limited=["quota.test"],
        schedule_limited=["night.test"],
        server_url="https://api.guard.test",
        on_blocked=_boom_cb,
    )
    assert not proxy.is_paused
    proxy.set_server_url("https://111.vn")
    proxy.set_server_url("https://203.0.113.10:8443")
    proxy.set_server_url("https://panel.guard.test")
    assert proxy._is_exempt("panel.guard.test")
    proxy.set_server_url("https://203.0.113.20")
    assert not proxy._is_exempt("")
    assert proxy._is_exempt("203.0.113.20")
    assert not proxy._is_exempt("not-an-ip.test")

    proxy.replace_whitelisted_domains(["allow.test"])
    assert proxy._is_exempt("allow.test")
    proxy.replace_blocked_domains(["bad.test"])
    proxy.replace_quota_limited_domains(["q.test"])
    proxy.replace_schedule_limited_domains(["s.test"])

    proxy.set_quota_exceeded(True)
    assert proxy.check_request("q.test", "/")[0] == "quota_exceeded"
    proxy.set_schedule_restricted(True)
    assert proxy.check_request("s.test", "/")[0] == "schedule_restricted"
    assert proxy.check_request("social.test", "/reels/1")[0] == "url_path"
    assert not proxy._should_mitm_host("video.test")

    proxy.set_paused(True)
    assert proxy.is_paused
    assert proxy.check_request("bad.test", "/") == (None, "")
    proxy._mitm_ca_cert = b"c"
    proxy._mitm_ca_key = b"k"
    assert not proxy._should_mitm_host("video.test")
    assert not proxy._should_mitm_host("111.vn")
    proxy.set_paused(False)
    assert proxy.check_request("111.vn", "/") == (None, "")

    proxy._record_blocked("localhost", "HTTP", "blacklist")
    proxy._record_blocked("bad.test", "HTTP", "blacklist")
    assert seen == ["bad.test"]
    assert len(proxy.drain_blocked_events()) == 1


def test_relay_bidirectional_and_connect_http_flows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    proxy = LocalHTTPProxy(port=0, blacklist=["blocked.test"])

    # _relay_bidirectional: empty select tick, forward data, EOF return.
    real_select = select.select
    calls = {"n": 0}

    def _select_once_empty(
        r: Any, w: Any, x: Any, timeout: float
    ) -> tuple[Any, Any, Any]:
        calls["n"] += 1
        if calls["n"] == 1:
            return ([], [], [])
        return real_select(r, w, x, timeout)

    monkeypatch.setattr(hp.select, "select", _select_once_empty)
    c_end, p_left = socket.socketpair()
    p_right, s_end = socket.socketpair()
    try:
        t = threading.Thread(
            target=proxy._relay_bidirectional,
            args=(p_left, p_right),
            daemon=True,
        )
        t.start()
        c_end.sendall(b"ping")
        assert s_end.recv(16) == b"ping"
        s_end.sendall(b"pong")
        assert c_end.recv(16) == b"pong"
        c_end.close()
        t.join(timeout=2.0)
    finally:
        for s in (c_end, p_left, p_right, s_end):
            s.close()

    # Loopback upstream TCP server for HTTP forward & CONNECT tunnel.
    upstream_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    upstream_srv.bind(("127.0.0.1", 0))
    upstream_srv.listen(4)
    up_port = int(upstream_srv.getsockname()[1])

    def _serve_upstream() -> None:
        for _ in range(2):
            conn, _ = upstream_srv.accept()
            with conn:
                data = conn.recv(4096)
                if b"TUNNEL_ECHO" in data:
                    conn.sendall(b"ECHO_OK")
                else:
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                        b"Connection: close\r\n\r\nOK"
                    )

    up_t = threading.Thread(target=_serve_upstream, daemon=True)
    up_t.start()

    # Start HTTP proxy in foreground thread and hit double-start + timeout.
    proxy._mitm_ca_cert = None
    fg_thread = threading.Thread(
        target=proxy.start, kwargs={"background": False}, daemon=True
    )
    fg_thread.start()
    assert proxy.wait_until_ready(timeout=2.0)
    proxy.start(background=True)  # Double-start early return.
    # Let accept loop time out at least once (timeout=0.5s).
    threading.Event().wait(0.6)

    try:
        # 1. Malformed / empty head / empty host early returns.
        with socket.create_connection(("127.0.0.1", proxy.bound_port)) as s:
            s.shutdown(socket.SHUT_WR)
            assert _recv_all(s) == b""
        with socket.create_connection(("127.0.0.1", proxy.bound_port)) as s:
            s.sendall(b"BADLINE\r\n\r\n")
            assert _recv_all(s) == b""
        with socket.create_connection(("127.0.0.1", proxy.bound_port)) as s:
            s.sendall(b"GET /no-host HTTP/1.1\r\n\r\n")
            assert _recv_all(s) == b""

        # 2. CONNECT blocked domain -> 403.
        with socket.create_connection(("127.0.0.1", proxy.bound_port)) as s:
            s.sendall(
                b"CONNECT blocked.test:443 HTTP/1.1\r\n"
                b"Host: blocked.test:443\r\n\r\n"
            )
            assert b"403 Forbidden" in _recv_all(s)

        # 3. CONNECT tunnel allowed host with leftover bytes.
        with socket.create_connection(("127.0.0.1", proxy.bound_port)) as s:
            s.settimeout(2.0)
            s.sendall(
                f"CONNECT 127.0.0.1:{up_port} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{up_port}\r\n\r\nTUNNEL_ECHO".encode("ascii")
            )
            resp = b""
            while b"ECHO_OK" not in resp:
                resp += s.recv(4096)
            assert b"200 Connection Established" in resp
            assert b"ECHO_OK" in resp

        # 4. HTTP blocked & HTTP forward allowed.
        with socket.create_connection(("127.0.0.1", proxy.bound_port)) as s:
            s.settimeout(2.0)
            s.sendall(
                b"GET http://blocked.test/path HTTP/1.1\r\n"
                b"Host: blocked.test\r\n\r\n"
            )
            assert b"403 Forbidden" in _recv_all(s)
        with socket.create_connection(("127.0.0.1", proxy.bound_port)) as s:
            s.settimeout(2.0)
            s.sendall(
                f"GET http://127.0.0.1:{up_port}/hello HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{up_port}\r\n\r\n".encode("ascii")
            )
            assert _recv_all(s).endswith(b"\r\n\r\nOK")
    finally:
        proxy.stop(timeout_sec=2.0)
        fg_thread.join(timeout=2.0)
        upstream_srv.close()
        up_t.join(timeout=2.0)

    # Also test background=True start path.
    bg_proxy = LocalHTTPProxy(port=0)
    bg_proxy.start(background=True)
    assert bg_proxy.wait_until_ready(timeout=2.0)
    bg_proxy.stop(timeout_sec=2.0)


def test_mitm_https_blocked_allowed_and_error_branches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ca_cert, ca_key = _make_test_ca()
    proxy = LocalHTTPProxy(
        port=0,
        url_rules=[UrlPathRule("video.test", "/shorts", "No shorts")],
        mitm_ca_cert=ca_cert,
        mitm_ca_key=ca_key,
        upstream_timeout=2.0,
    )
    # Build leaf cert context twice to cover cache hit.
    assert proxy._build_leaf_ssl_context("video.test") is not None
    assert proxy._build_leaf_ssl_context("video.test") is not None

    # Local TLS upstream server presenting cert signed by test CA.
    up_cert, up_key = generate_ephemeral_leaf_cert(
        "video.test", ca_cert, ca_key
    )
    up_ctx = _make_ssl_ctx_from_pem(up_cert, up_key, server=True)
    up_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    up_srv.bind(("127.0.0.1", 0))
    up_srv.listen(2)
    up_port = int(up_srv.getsockname()[1])

    def _serve_tls_up() -> None:
        conn, _ = up_srv.accept()
        with conn, up_ctx.wrap_socket(conn, server_side=True) as tls_up:
            tls_up.recv(4096)
            tls_up.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n"
                b"Connection: close\r\n\r\nALLOW"
            )

    up_t = threading.Thread(target=_serve_tls_up, daemon=True)
    up_t.start()

    real_create_conn = socket.create_connection

    def _redirect_conn(
        addr: tuple[str, int], timeout: float | None = None
    ) -> socket.socket:
        return real_create_conn(("127.0.0.1", up_port), timeout=timeout)

    monkeypatch.setattr(hp.socket, "create_connection", _redirect_conn)
    monkeypatch.setattr(
        hp.ssl,
        "create_default_context",
        lambda: _make_ca_client_ctx(ca_cert),
    )

    cli_ctx = _make_ca_client_ctx(ca_cert)

    def _run_mitm_client(
        request_bytes: bytes, *, close_after_tls: bool = False
    ) -> bytes:
        with real_create_conn(
            ("127.0.0.1", proxy.bound_port), timeout=2.0
        ) as cli_end:
            cli_end.sendall(
                b"CONNECT video.test:443 HTTP/1.1\r\n"
                b"Host: video.test:443\r\n\r\n"
            )
            established = cli_end.recv(1024)
            assert b"200 Connection Established" in established
            with cli_ctx.wrap_socket(
                cli_end, server_hostname="video.test"
            ) as tls_cli:
                if close_after_tls:
                    tls_cli.sendall(b"GET /partial HTTP/1.1\r\n")
                    with contextlib.suppress(
                        ssl.SSLEOFError,
                        BrokenPipeError,
                        ConnectionResetError,
                    ):
                        tls_cli.unwrap()
                    return b""
                tls_cli.sendall(request_bytes)
                return _recv_all(tls_cli)

    proxy.start(background=True)
    assert proxy.wait_until_ready(timeout=2.0)
    try:
        # Blocked HTTPS path -> 403 NT4 HTML.
        resp_blk = _run_mitm_client(
            b"GET /shorts/123 HTTP/1.1\r\nHost: video.test\r\n\r\n"
        )
        assert b"403 Forbidden" in resp_blk
        assert proxy.drain_blocked_events()[0].subject == "video.test"

        # Allowed HTTPS path -> relayed to TLS upstream.
        resp_ok = _run_mitm_client(
            b"GET /watch?v=1 HTTP/1.1\r\nHost: video.test\r\n\r\n"
        )
        assert resp_ok.endswith(b"\r\n\r\nALLOW")

        # MITM early returns: EOF and malformed request line.
        assert _run_mitm_client(b"", close_after_tls=True) == b""
        assert _run_mitm_client(b"BAD\r\n\r\n") == b""
    finally:
        proxy.stop(timeout_sec=2.0)
        up_srv.close()
        up_t.join(timeout=2.0)

    # _handle_client OSError & close() OSError.
    class _BrokenSock:
        def settimeout(self, _t: float) -> None:
            raise OSError("boom")

        def close(self) -> None:
            raise OSError("close boom")

    proxy._handle_client(_BrokenSock())  # type: ignore[arg-type]


def test_stop_errors_and_windows_proxy_helpers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    proxy = LocalHTTPProxy(port=0)

    class _BadSrv:
        def close(self) -> None:
            raise OSError("close failed")

    joined = {"yes": False}

    class _AliveThread:
        def is_alive(self) -> bool:
            return True

        def join(self, timeout: float = 2.0) -> None:
            assert timeout == 1.5
            joined["yes"] = True

    proxy._server_sock = _BadSrv()  # type: ignore[assignment]
    proxy._thread = _AliveThread()  # type: ignore[assignment]
    proxy.stop(timeout_sec=1.5)
    assert joined["yes"]

    # Non-Windows returns False cleanly on both Linux CI and mocked Windows.
    monkeypatch.setattr(sys, "platform", "linux")
    assert set_windows_system_proxy("127.0.0.1", 8080) is False
    assert clear_windows_system_proxy() is False

    # Mocked Windows winreg branch.
    writes: list[tuple[str, int, Any]] = []

    class _FakeKey:
        def __enter__(self) -> _FakeKey:
            return self

        def __exit__(self, *_args: Any) -> None:
            pass

    fake_winreg = types.SimpleNamespace(
        HKEY_CURRENT_USER="HKCU",
        KEY_SET_VALUE=2,
        REG_DWORD=4,
        REG_SZ=1,
        OpenKey=lambda *_args: _FakeKey(),
        SetValueEx=lambda _k, name, _r, kind, val: writes.append(
            (name, kind, val)
        ),
    )
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setitem(sys.modules, "winreg", fake_winreg)
    assert set_windows_system_proxy("127.0.0.1", 8080) is True
    assert clear_windows_system_proxy() is True
    assert writes == [
        ("ProxyEnable", 4, 1),
        ("ProxyServer", 1, "127.0.0.1:8080"),
        ("ProxyEnable", 4, 0),
    ]
