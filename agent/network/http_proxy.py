"""
Local HTTP/HTTPS Filtering Proxy for path-based filtering (Item 5).
Complies with:
- NT2: Logs pure FQDN only in BlockedDomainEvent (never path/query strings).
- NT4: Returns transparent Vietnamese HTTP 403 explanation HTML page.
- NT6: Never blocks the 7 emergency domains or Cloud VPS server host/IP.
- Supports Parent Break Mode via set_paused(True).
- Supports HTTPS CONNECT host filtering by default, and optional local CA
  leaf-cert TLS inspection for HTTPS path filtering when configured.
"""

from __future__ import annotations

import datetime as dt
import html
import ipaddress
import logging
import select
import socket
import ssl
import sys
import tempfile
import threading
import urllib.parse
from collections import deque
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from agent.network.dns_proxy import (
    EMERGENCY_WHITELIST,
    BlockedDomainEvent,
    _parse_server_exempt,
    _utc_now_iso,
)
from agent.network.domain_matcher import DomainMatcher, normalize_domain

logger = logging.getLogger("OGK-HTTPProxy")

DEFAULT_PROXY_HOST = "127.0.0.1"
DEFAULT_PROXY_PORT = 8080
DEFAULT_HEADER_LIMIT = 65536
DEFAULT_RELAY_CHUNK = 16384


@dataclass(frozen=True)
class UrlPathRule:
    """Quy tắc chặn đường dẫn cụ thể theo host và path_prefix."""

    host: str
    path_prefix: str
    notes: str = ""

    def matches(self, request_host: str, request_path: str) -> bool:
        norm_req_host = normalize_domain(request_host)
        if not norm_req_host:
            return False
        rule_host = self.host.strip().lower().rstrip(".")
        if rule_host.startswith("*."):
            suffix = rule_host[2:]
            host_ok = norm_req_host == suffix or norm_req_host.endswith(
                "." + suffix
            )
        else:
            host_ok = norm_req_host == rule_host or norm_req_host.endswith(
                "." + rule_host
            )
        if not host_ok:
            return False
        prefix = self.path_prefix.strip() or "/"
        if not prefix.startswith("/"):
            prefix = "/" + prefix
        clean_path = request_path.split("?", 1)[0].split("#", 1)[0] or "/"
        return clean_path.lower().startswith(prefix.lower())


def build_nt4_block_html(
    domain: str, reason: str, actor: str = "Phụ huynh"
) -> bytes:
    """Tạo trang HTML 403 tiếng Việt minh bạch theo NT4 (không lộ path)."""
    safe_domain = html.escape(normalize_domain(domain) or "trang-web")
    safe_reason = html.escape(reason)
    safe_actor = html.escape(actor)
    body = (
        "<!doctype html><html lang='vi'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>Trang đang tạm chặn — OpenGuard Kids</title>"
        "<style>body{font-family:'Be Vietnam Pro',system-ui,"
        "'Segoe UI',sans-serif;"
        "background:#f8fafc;color:#0f172a;display:flex;align-items:center;"
        "justify-content:center;min-height:100vh;margin:0;padding:16px}"
        ".card{max-width:480px;background:#fff;border:1px solid #e2e8f0;"
        "border-radius:14px;padding:24px;box-shadow:0 8px 24px #0f172a14}"
        "h1{font-size:20px;margin:0 0 8px;color:#0f766e}"
        "p{line-height:1.55;margin:8px 0}.meta{background:#f1f5f9;"
        "padding:10px 12px;border-radius:8px;font-size:14px}"
        ".safe{font-size:13px;color:#475569;margin-top:14px}</style></head>"
        "<body><div class='card'><h1>Trang này đang tạm nghỉ</h1>"
        f"<p>Tên miền: <strong>{safe_domain}</strong></p>"
        f"<div class='meta'><strong>Lý do:</strong> {safe_reason}<br>"
        f"<strong>Người đặt quy tắc:</strong> {safe_actor}</div>"
        "<p class='safe'>Nếu em cần hỗ trợ khẩn cấp, các trang cứu nạn "
        "<strong>111.vn</strong> và <strong>tongdai111.vn</strong> "
        "luôn mở 24/7.</p></div></body></html>"
    )
    return body.encode("utf-8")


def _http_403_response(domain: str, reason: str) -> bytes:
    html_body = build_nt4_block_html(domain, reason)
    headers = (
        "HTTP/1.1 403 Forbidden\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        f"Content-Length: {len(html_body)}\r\n"
        "Connection: close\r\n"
        "X-OpenGuard-Blocked: 1\r\n\r\n"
    ).encode("ascii")
    return headers + html_body


def generate_ephemeral_leaf_cert(
    hostname: str,
    ca_cert_pem: bytes,
    ca_key_pem: bytes,
) -> tuple[bytes, bytes]:
    """Sinh chứng chỉ TLS lá ngắn hạn ký bởi Local CA cho HTTPS MITM."""
    ca_cert = x509.load_pem_x509_certificate(ca_cert_pem)
    ca_key = serialization.load_pem_private_key(ca_key_pem, password=None)
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = dt.datetime.now(dt.UTC)
    norm_host = normalize_domain(hostname) or hostname.strip().lower()
    san_entry: x509.GeneralName
    try:
        san_entry = x509.IPAddress(ipaddress.ip_address(norm_host))
    except ValueError:
        san_entry = x509.DNSName(norm_host)
    cert = (
        x509.CertificateBuilder()
        .subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, norm_host)])
        )
        .issuer_name(ca_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([san_entry]), critical=False
        )
        .sign(ca_key, hashes.SHA256())  # type: ignore[arg-type]
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = leaf_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    return cert_pem, key_pem


def _parse_host_port(raw: str, default_port: int) -> tuple[str, int]:
    cleaned = raw.strip()
    if cleaned.startswith("[") and "]" in cleaned:
        host_part, _, rest = cleaned[1:].partition("]")
        port_part = rest.lstrip(":")
        port = int(port_part) if port_part.isdigit() else default_port
        return host_part.lower(), port
    if cleaned.count(":") == 1:
        host_part, port_part = cleaned.rsplit(":", 1)
        if port_part.isdigit():
            return host_part.strip().lower(), int(port_part)
    return cleaned.lower(), default_port


def _read_http_head(sock: socket.socket) -> tuple[bytes, bytes] | None:
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        if len(buf) >= DEFAULT_HEADER_LIMIT:
            return None
        chunk = sock.recv(4096)
        if not chunk:
            return None
        buf.extend(chunk)
    sep = buf.index(b"\r\n\r\n") + 4
    return bytes(buf[:sep]), bytes(buf[sep:])


def _parse_request_target(
    method: str, target: str, headers: Mapping[str, str]
) -> tuple[str, int, str, str]:
    """Trả về (host, port, path_for_match, origin_form_target)."""
    if method == "CONNECT":
        host, port = _parse_host_port(target, 443)
        return host, port, "/", target
    if target.startswith(("http://", "https://")):
        parsed = urllib.parse.urlsplit(target)
        host = (parsed.hostname or "").lower()
        default_port = 443 if parsed.scheme == "https" else 80
        port = parsed.port or default_port
        path_only = parsed.path or "/"
        origin_target = path_only + (
            f"?{parsed.query}" if parsed.query else ""
        )
        return host, port, path_only, origin_target
    host_hdr = headers.get("host", "")
    host, port = _parse_host_port(host_hdr, 80)
    path_only = target.split("?", 1)[0].split("#", 1)[0] or "/"
    return host, port, path_only, target


def _rewrite_head_for_origin(
    method: str,
    origin_target: str,
    version: str,
    raw_headers: list[str],
) -> bytes:
    lines = [f"{method} {origin_target} {version}"]
    for line in raw_headers:
        low = line.lower()
        if low.startswith(("proxy-connection:", "proxy-authorization:")):
            continue
        if low.startswith("connection:"):
            continue
        lines.append(line)
    lines.append("Connection: close")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1")


class LocalHTTPProxy:
    """Proxy HTTP/HTTPS cục bộ lọc theo đường dẫn URL (tuân thủ NT2/NT4/NT6)."""

    def __init__(
        self,
        host: str = DEFAULT_PROXY_HOST,
        port: int = DEFAULT_PROXY_PORT,
        *,
        url_rules: Iterable[UrlPathRule | Mapping[str, Any]] = (),
        blacklist: Iterable[str] = (),
        whitelist: Iterable[str] = (),
        quota_limited: Iterable[str] = (),
        schedule_limited: Iterable[str] = (),
        server_url: str | None = None,
        mitm_ca_cert: bytes | None = None,
        mitm_ca_key: bytes | None = None,
        upstream_timeout: float = 5.0,
        max_blocked_events: int = 10_000,
        on_blocked: Callable[[BlockedDomainEvent], None] | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self._bound_port = port
        self._upstream_timeout = float(upstream_timeout)
        self._mitm_ca_cert = mitm_ca_cert
        self._mitm_ca_key = mitm_ca_key
        self._on_blocked = on_blocked
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._ready_event = threading.Event()
        self._server_sock: socket.socket | None = None
        self._thread: threading.Thread | None = None

        self._whitelist_matcher: DomainMatcher[bool] = DomainMatcher()
        self._blacklist_matcher: DomainMatcher[bool] = DomainMatcher()
        self._quota_matcher: DomainMatcher[bool] = DomainMatcher()
        self._schedule_matcher: DomainMatcher[bool] = DomainMatcher()
        self._server_exempt_domains: set[str] = set()
        self._server_exempt_ips: set[str] = set()
        self._url_rules: tuple[UrlPathRule, ...] = ()
        self._quota_exceeded = False
        self._schedule_restricted = False
        self._paused = False
        self._blocked_events: deque[BlockedDomainEvent] = deque(
            maxlen=max_blocked_events
        )
        self._cert_cache: dict[str, tuple[bytes, bytes]] = {}

        self._whitelist_matcher.add_many(
            EMERGENCY_WHITELIST, True, include_subdomains=True
        )
        if server_url:
            self.set_server_url(server_url)
        if whitelist:
            self._whitelist_matcher.add_many(
                whitelist, True, include_subdomains=True
            )
        if blacklist:
            self._blacklist_matcher.add_many(
                blacklist, True, include_subdomains=True
            )
        if quota_limited:
            self._quota_matcher.add_many(
                quota_limited, True, include_subdomains=True
            )
        if schedule_limited:
            self._schedule_matcher.add_many(
                schedule_limited, True, include_subdomains=True
            )
        self.set_url_rules(url_rules)

    @property
    def bound_port(self) -> int:
        return self._bound_port

    @property
    def is_paused(self) -> bool:
        with self._lock:
            return self._paused

    def set_paused(self, paused: bool) -> None:
        """Tạm dừng lọc URL/domain khi bật chế độ tạm nghỉ của phụ huynh."""
        with self._lock:
            self._paused = bool(paused)

    def set_quota_exceeded(self, exceeded: bool) -> None:
        with self._lock:
            self._quota_exceeded = bool(exceeded)

    def set_schedule_restricted(self, restricted: bool) -> None:
        with self._lock:
            self._schedule_restricted = bool(restricted)

    def set_server_url(self, server_url: str | None) -> None:
        exempt_dom, exempt_ip = _parse_server_exempt(server_url)
        with self._lock:
            for old_dom in self._server_exempt_domains:
                if old_dom not in EMERGENCY_WHITELIST:
                    self._whitelist_matcher.remove(old_dom)
            self._server_exempt_domains.clear()
            self._server_exempt_ips.clear()
            if exempt_dom:
                self._server_exempt_domains.add(exempt_dom)
                if exempt_dom not in EMERGENCY_WHITELIST:
                    self._whitelist_matcher.add(
                        exempt_dom, True, include_subdomains=False
                    )
            if exempt_ip:
                self._server_exempt_ips.add(exempt_ip)

    def set_url_rules(
        self, rules: Iterable[UrlPathRule | Mapping[str, Any]]
    ) -> None:
        parsed: list[UrlPathRule] = []
        for item in rules:
            if isinstance(item, UrlPathRule):
                parsed.append(item)
            elif isinstance(item, Mapping):
                host = str(item.get("host") or "").strip().lower()
                prefix = str(item.get("path_prefix") or "/").strip()
                notes = str(item.get("notes") or "").strip()
                if host and prefix:
                    parsed.append(UrlPathRule(host, prefix, notes))
        with self._lock:
            self._url_rules = tuple(parsed)

    def replace_whitelisted_domains(self, domains: Iterable[str]) -> None:
        with self._lock:
            self._whitelist_matcher.clear()
            self._whitelist_matcher.add_many(
                EMERGENCY_WHITELIST, True, include_subdomains=True
            )
            self._whitelist_matcher.add_many(
                self._server_exempt_domains - EMERGENCY_WHITELIST,
                True,
                include_subdomains=False,
            )
            self._whitelist_matcher.add_many(
                domains, True, include_subdomains=True
            )

    def replace_blocked_domains(self, domains: Iterable[str]) -> None:
        with self._lock:
            self._blacklist_matcher.clear()
            self._blacklist_matcher.add_many(
                domains, True, include_subdomains=True
            )

    def replace_quota_limited_domains(self, domains: Iterable[str]) -> None:
        with self._lock:
            self._quota_matcher.clear()
            self._quota_matcher.add_many(
                domains, True, include_subdomains=True
            )

    def replace_schedule_limited_domains(
        self, domains: Iterable[str]
    ) -> None:
        with self._lock:
            self._schedule_matcher.clear()
            self._schedule_matcher.add_many(
                domains, True, include_subdomains=True
            )

    def drain_blocked_events(self) -> list[BlockedDomainEvent]:
        with self._lock:
            events = list(self._blocked_events)
            self._blocked_events.clear()
            return events

    def _is_exempt(self, host: str) -> bool:
        clean = host.strip().lower().strip("[]").rstrip(".")
        if not clean:
            return False
        with self._lock:
            if clean in self._server_exempt_domains:
                return True
            if self._server_exempt_ips:
                try:
                    if str(ipaddress.ip_address(clean)) in (
                        self._server_exempt_ips
                    ):
                        return True
                except ValueError:
                    pass
            return self._whitelist_matcher.is_match(clean)

    def check_request(self, host: str, path: str) -> tuple[str | None, str]:
        """Kiểm tra (block_reason_code, thông_điệp_NT4) cho host & path."""
        clean_host = normalize_domain(host) or host.strip().lower()
        with self._lock:
            if self._paused:
                return None, ""
        if self._is_exempt(clean_host):
            return None, ""
        with self._lock:
            if self._blacklist_matcher.is_match(clean_host):
                return (
                    "blacklist",
                    "Tên miền này nằm trong danh sách chặn của Phụ huynh.",
                )
            if self._quota_exceeded and self._quota_matcher.is_match(
                clean_host
            ):
                return (
                    "quota_exceeded",
                    "Đã hết hạn mức thời gian sử dụng hôm nay.",
                )
            if self._schedule_restricted and self._schedule_matcher.is_match(
                clean_host
            ):
                return (
                    "schedule_restricted",
                    "Đang ngoài khung giờ được phép truy cập.",
                )
            for rule in self._url_rules:
                if rule.matches(clean_host, path):
                    return (
                        "url_path",
                        rule.notes
                        or "Mục này đang được phụ huynh tạm hạn chế.",
                    )
        return None, ""

    def _should_mitm_host(self, host: str) -> bool:
        if not self._mitm_ca_cert or not self._mitm_ca_key:
            return False
        clean_host = normalize_domain(host)
        if not clean_host or self._is_exempt(clean_host):
            return False
        with self._lock:
            if self._paused:
                return False
            return any(
                rule.matches(clean_host, rule.path_prefix)
                for rule in self._url_rules
            )

    def _record_blocked(self, host: str, proto: str, reason: str) -> None:
        """Ghi BlockedDomainEvent chỉ chứa FQDN thuần (tuyệt đối NT2)."""
        norm_host = normalize_domain(host)
        if not norm_host or "." not in norm_host:
            return
        event = BlockedDomainEvent(
            subject=norm_host,
            qtype=proto,
            reason=reason,
            timestamp=_utc_now_iso(),
        )
        with self._lock:
            self._blocked_events.append(event)
        if self._on_blocked is not None:
            try:
                self._on_blocked(event)
            except Exception:
                logger.debug("HTTPProxy on_blocked failed", exc_info=True)

    def _build_leaf_ssl_context(self, hostname: str) -> ssl.SSLContext:
        assert self._mitm_ca_cert is not None
        assert self._mitm_ca_key is not None
        with self._lock:
            pair = self._cert_cache.get(hostname)
        if pair is None:
            pair = generate_ephemeral_leaf_cert(
                hostname, self._mitm_ca_cert, self._mitm_ca_key
            )
            with self._lock:
                self._cert_cache[hostname] = pair
        cert_pem, key_pem = pair
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        with (
            tempfile.NamedTemporaryFile(delete=False, suffix=".pem") as cf,
            tempfile.NamedTemporaryFile(delete=False, suffix=".pem") as kf,
        ):
            cf.write(cert_pem)
            kf.write(key_pem)
            cert_path, key_path = Path(cf.name), Path(kf.name)
        try:
            ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        finally:
            cert_path.unlink(missing_ok=True)
            key_path.unlink(missing_ok=True)
        return ctx

    def _relay_bidirectional(
        self, left: socket.socket, right: socket.socket
    ) -> None:
        sockets = [left, right]
        while not self._stop_event.is_set():
            readable, _, _ = select.select(sockets, [], [], 1.0)
            if not readable:
                continue
            for src in readable:
                data = src.recv(DEFAULT_RELAY_CHUNK)
                if not data:
                    return
                dst = right if src is left else left
                dst.sendall(data)

    def _handle_mitm_https(
        self, client_sock: socket.socket, host: str, port: int
    ) -> None:
        client_sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        server_ctx = self._build_leaf_ssl_context(host)
        with server_ctx.wrap_socket(client_sock, server_side=True) as tls_cli:
            tls_cli.settimeout(self._upstream_timeout)
            head_res = _read_http_head(tls_cli)
            if head_res is None:
                return
            head_bytes, leftover = head_res
            lines = head_bytes.decode("iso-8859-1").split("\r\n")
            req_line = lines[0].split(" ")
            if len(req_line) < 3:
                return
            method, target, version = req_line[0], req_line[1], req_line[2]
            path_only = target.split("?", 1)[0].split("#", 1)[0] or "/"
            reason_code, reason_msg = self.check_request(host, path_only)
            if reason_code is not None:
                self._record_blocked(host, "HTTPS", reason_code)
                tls_cli.sendall(_http_403_response(host, reason_msg))
                return
            raw_hdrs = [ln for ln in lines[1:] if ln]
            out_head = _rewrite_head_for_origin(
                method, target, version, raw_hdrs
            )
            client_ctx = ssl.create_default_context()
            with (
                socket.create_connection(
                    (host, port), timeout=self._upstream_timeout
                ) as raw_up,
                client_ctx.wrap_socket(raw_up, server_hostname=host) as tls_up,
            ):
                tls_up.sendall(out_head + leftover)
                self._relay_bidirectional(tls_cli, tls_up)

    def _handle_client(self, client_sock: socket.socket) -> None:
        try:
            client_sock.settimeout(self._upstream_timeout)
            head_res = _read_http_head(client_sock)
            if head_res is None:
                return
            head_bytes, leftover = head_res
            lines = head_bytes.decode("iso-8859-1").split("\r\n")
            if not lines:
                return
            parts = lines[0].split(" ")
            if len(parts) < 3:
                return
            method, target, version = parts[0].upper(), parts[1], parts[2]
            raw_hdrs = [ln for ln in lines[1:] if ln]
            headers: dict[str, str] = {}
            for line in raw_hdrs:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            host, port, path_only, origin_target = _parse_request_target(
                method, target, headers
            )
            if not host:
                return

            if method == "CONNECT":
                reason_code, reason_msg = self.check_request(host, "/")
                if reason_code is not None:
                    self._record_blocked(host, "HTTPS", reason_code)
                    client_sock.sendall(_http_403_response(host, reason_msg))
                    return
                if self._should_mitm_host(host):
                    self._handle_mitm_https(client_sock, host, port)
                    return
                with socket.create_connection(
                    (host, port), timeout=self._upstream_timeout
                ) as upstream:
                    client_sock.sendall(
                        b"HTTP/1.1 200 Connection Established\r\n\r\n"
                    )
                    if leftover:
                        upstream.sendall(leftover)
                    self._relay_bidirectional(client_sock, upstream)
                return

            reason_code, reason_msg = self.check_request(host, path_only)
            if reason_code is not None:
                self._record_blocked(host, "HTTP", reason_code)
                client_sock.sendall(_http_403_response(host, reason_msg))
                return

            out_head = _rewrite_head_for_origin(
                method, origin_target, version, raw_hdrs
            )
            with socket.create_connection(
                (host, port), timeout=self._upstream_timeout
            ) as upstream:
                upstream.sendall(out_head + leftover)
                while True:
                    chunk = upstream.recv(DEFAULT_RELAY_CHUNK)
                    if not chunk:
                        break
                    client_sock.sendall(chunk)
        except OSError:
            pass
        finally:
            try:
                client_sock.close()
            except OSError:
                pass

    def _serve_forever(self) -> None:
        srv = self._server_sock
        assert srv is not None
        self._ready_event.set()
        while not self._stop_event.is_set():
            try:
                cli, _addr = srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            worker = threading.Thread(
                target=self._handle_client,
                args=(cli,),
                daemon=True,
            )
            worker.start()

    def start(self, *, background: bool = False) -> None:
        """Bind socket HTTP/HTTPS proxy và lắng nghe kết nối cục bộ."""
        with self._lock:
            if self._server_sock is not None:
                return
            self._stop_event.clear()
            self._ready_event.clear()
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind((self.host, self.port))
            srv.listen(64)
            srv.settimeout(0.5)
            self._server_sock = srv
            self._bound_port = int(srv.getsockname()[1])
        if background:
            t = threading.Thread(
                target=self._serve_forever,
                name="OGK-HTTPProxy",
                daemon=True,
            )
            self._thread = t
            t.start()
        else:
            self._serve_forever()

    def wait_until_ready(self, timeout: float = 2.0) -> bool:
        return self._ready_event.wait(timeout=timeout)

    def stop(self, timeout_sec: float = 2.0) -> None:
        self._stop_event.set()
        with self._lock:
            srv = self._server_sock
            self._server_sock = None
            thread = self._thread
            self._thread = None
        if srv is not None:
            try:
                srv.close()
            except OSError:
                pass
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout_sec)


def set_windows_system_proxy(host: str, port: int) -> bool:
    """Cấu hình tùy chọn WinINET Proxy trên Windows (tắt mặc định)."""
    if sys.platform != "win32":
        return False
    import winreg

    key_path = (
        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    )
    with winreg.OpenKey(
        winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE
    ) as key:
        winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1)
        winreg.SetValueEx(
            key, "ProxyServer", 0, winreg.REG_SZ, f"{host}:{port}"
        )
    return True


def clear_windows_system_proxy() -> bool:
    """Tắt WinINET Proxy trên Windows khi dừng proxy."""
    if sys.platform != "win32":
        return False
    import winreg

    key_path = (
        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    )
    with winreg.OpenKey(
        winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE
    ) as key:
        winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
    return True
