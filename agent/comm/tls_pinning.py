"""
TLS Certificate Pinning cho Agent <-> Cloud VPS / Local Lab (F5).
Phân hệ: agent/comm/tls_pinning.py (TV2 - Phú phối hợp TV3).

Tính năng bảo mật:
- Ghim khóa công khai SPKI SHA-256 (RFC 7469: 'sha256/<base64>') bằng bộ
  phân tích ASN.1 DER thuần stdlib (không phụ thuộc thư viện ngoài).
- Hỗ trợ ghim Root/Intermediate CA của Let's Encrypt (ISRG Root X1/X2) qua
  CA bundle + SPKI pin để KHÔNG lỗi khi chứng chỉ leaf tự gia hạn 90 ngày.
- Hỗ trợ chế độ CA tự ký (Local Lab) và ghim trực tiếp peer/chain SPKI.
- Ép buộc tối thiểu TLS 1.2; từ chối ngay khi chứng chỉ không khớp bằng
  CertificatePinningError trước khi gửi JWT/PIN lên đường truyền.
"""

from __future__ import annotations

import base64
import binascii
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
import hmac
import os
import re
import ssl
from typing import Any, Literal

import certifi
import requests
from requests.adapters import HTTPAdapter

# Giá trị SPKI SHA-256 chuẩn của Let's Encrypt Root CAs (đã đối chiếu certifi)
LETS_ENCRYPT_ISRG_ROOT_X1_SPKI: str = (
    "sha256/C5+lpZ7tcVwmwQIMcRtPbsQtWLABXhQzejna0wHFr8M="
)
LETS_ENCRYPT_ISRG_ROOT_X2_SPKI: str = (
    "sha256/diGVwiVYbubAI3RW4hB9xU8e/CH2GnkuvVFZE8zmgzI="
)
LETS_ENCRYPT_ROOT_SPKI_PINS: tuple[str, ...] = (
    LETS_ENCRYPT_ISRG_ROOT_X1_SPKI,
    LETS_ENCRYPT_ISRG_ROOT_X2_SPKI,
)

PinMode = Literal["ca_or_peer", "strict_peer"]

_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----\s+.*?\s+-----END CERTIFICATE-----",
    re.DOTALL,
)
_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_FALSE_STRINGS: frozenset[str] = frozenset({"0", "false", "no", "off"})


class CertificatePinningError(ssl.SSLError):
    """Ngoại lệ khi chứng chỉ TLS không khớp SPKI pin hoặc CA tin cậy."""


def _read_der_tlv(data: bytes, offset: int) -> tuple[int, int, int]:
    """Đọc một phần tử ASN.1 DER (tag, value_start, next_offset)."""
    total = len(data)
    if offset + 2 > total:
        raise ValueError("Truncated DER TLV header.")
    tag = data[offset]
    length_byte = data[offset + 1]
    pos = offset + 2
    if length_byte < 0x80:
        length = length_byte
    else:
        num_octets = length_byte & 0x7F
        if num_octets == 0 or num_octets > 4 or pos + num_octets > total:
            raise ValueError("Invalid DER length encoding.")
        length = int.from_bytes(data[pos:pos + num_octets], "big")
        pos += num_octets
    end = pos + length
    if end > total:
        raise ValueError("DER element exceeds buffer length.")
    return tag, pos, end


def extract_spki_der_from_cert_der(cert_der: bytes) -> bytes:
    """Trích xuất nguyên khối SubjectPublicKeyInfo (DER) từ X.509 DER."""
    tag, cert_val, _ = _read_der_tlv(cert_der, 0)
    if tag != 0x30:
        raise ValueError("X.509 certificate must start with SEQUENCE.")

    tbs_tag, cursor, tbs_end = _read_der_tlv(cert_der, cert_val)
    if tbs_tag != 0x30:
        raise ValueError("TBSCertificate must be a SEQUENCE.")

    # Bỏ qua trường version [0] EXPLICIT tùy chọn (X.509 v2/v3)
    first_tag, _, next_pos = _read_der_tlv(cert_der, cursor)
    if first_tag == 0xA0:
        cursor = next_pos

    # Bỏ qua 5 trường: serialNumber, signature, issuer, validity, subject
    for _ in range(5):
        _, _, cursor = _read_der_tlv(cert_der, cursor)

    spki_start = cursor
    spki_tag, _, spki_end = _read_der_tlv(cert_der, spki_start)
    if spki_tag != 0x30 or spki_end > tbs_end:
        raise ValueError("SubjectPublicKeyInfo must be a SEQUENCE inside TBS.")
    return cert_der[spki_start:spki_end]


def compute_spki_sha256_pin(cert_der: bytes) -> str:
    """Tính pin SPKI SHA-256 chuẩn 'sha256/<base64>' từ chứng chỉ DER."""
    spki_der = extract_spki_der_from_cert_der(cert_der)
    digest = hashlib.sha256(spki_der).digest()
    encoded = base64.b64encode(digest).decode("ascii")
    return f"sha256/{encoded}"


def normalize_spki_pin(raw: str) -> str:
    """Chuẩn hóa pin dạng 'sha256/<b64>', 'sha256:<hex>' hoặc 64-hex."""
    cleaned = raw.strip()
    if cleaned.lower().startswith("sha256/"):
        b64_part = cleaned[7:].strip()
        try:
            decoded = base64.b64decode(b64_part, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError(f"Invalid base64 SPKI pin: {raw!r}") from exc
        if len(decoded) != 32:
            raise ValueError("SPKI SHA-256 pin must decode to 32 bytes.")
        return "sha256/" + base64.b64encode(decoded).decode("ascii")

    hex_part = (
        cleaned[7:].strip()
        if cleaned.lower().startswith("sha256:")
        else cleaned
    )
    if _HEX_RE.match(hex_part):
        digest = bytes.fromhex(hex_part)
        return "sha256/" + base64.b64encode(digest).decode("ascii")
    raise ValueError(f"Unsupported SPKI SHA-256 pin format: {raw!r}")


def pem_bundle_to_der_certs(pem_text: str) -> list[bytes]:
    """Chuyển chuỗi PEM chứa 1 hoặc nhiều chứng chỉ X.509 sang list DER."""
    blocks = _PEM_BLOCK_RE.findall(pem_text)
    return [ssl.PEM_cert_to_DER_cert(block) for block in blocks]


def _pin_in_expected(candidate: str, expected_pins: Sequence[str]) -> bool:
    return any(hmac.compare_digest(candidate, exp) for exp in expected_pins)


def verify_ca_bundle_pins(
    ca_bundle_path: str,
    expected_pins: Sequence[str],
) -> list[str]:
    """Xác minh toàn bộ CA anchor trong tệp PEM khớp danh sách SPKI pin."""
    if not os.path.isfile(ca_bundle_path):
        raise CertificatePinningError(
            f"TLS CA bundle not found: {ca_bundle_path}"
        )
    with open(ca_bundle_path, encoding="utf-8") as handle:
        pem_text = handle.read()
    der_certs = pem_bundle_to_der_certs(pem_text)
    if not der_certs:
        raise CertificatePinningError(
            f"TLS CA bundle contains no valid PEM certificates: "
            f"{ca_bundle_path}"
        )
    normalized = tuple(normalize_spki_pin(p) for p in expected_pins)
    computed: list[str] = []
    for cert_der in der_certs:
        pin = compute_spki_sha256_pin(cert_der)
        if not _pin_in_expected(pin, normalized):
            raise CertificatePinningError(
                f"CA certificate SPKI pin mismatch in {ca_bundle_path}: "
                f"got {pin}"
            )
        computed.append(pin)
    return computed


def find_pinned_root_certs_der(
    expected_pins: Sequence[str],
    *,
    extra_pem_bundles: Sequence[str] = (),
) -> list[bytes]:
    """Tìm Root CA (DER) trong OS store/certifi khớp SPKI pin (Py 3.11+)."""
    normalized = tuple(normalize_spki_pin(p) for p in expected_pins)
    if not normalized:
        return []
    default_ctx = ssl.create_default_context()
    raw_sources: list[bytes] = list(default_ctx.get_ca_certs(binary_form=True))
    raw_sources.extend(pem_bundle_to_der_certs(certifi.contents()))
    for pem_bundle in extra_pem_bundles:
        raw_sources.extend(pem_bundle_to_der_certs(pem_bundle))

    matched: list[bytes] = []
    seen: set[bytes] = set()
    for cert_der in raw_sources:
        if cert_der in seen:
            continue
        seen.add(cert_der)
        if _pin_in_expected(compute_spki_sha256_pin(cert_der), normalized):
            matched.append(cert_der)
    return matched


def verify_peer_spki_pins(
    cert_chain_der: Sequence[bytes],
    expected_pins: Sequence[str],
) -> str:
    """Xác minh tối thiểu 1 chứng chỉ trong chuỗi peer khớp SPKI pin."""
    if not cert_chain_der:
        raise CertificatePinningError(
            "Peer did not present any TLS certificate for SPKI pinning."
        )
    normalized = tuple(normalize_spki_pin(p) for p in expected_pins)
    observed: list[str] = []
    for cert_der in cert_chain_der:
        pin = compute_spki_sha256_pin(cert_der)
        observed.append(pin)
        if _pin_in_expected(pin, normalized):
            return pin
    raise CertificatePinningError(
        f"TLS SPKI pin mismatch: observed={observed}, expected={normalized}"
    )


def extract_peer_chain_der(ssl_obj: Any) -> list[bytes]:
    """Lấy danh sách DER từ SSLSocket/SSLObject (ưu tiên full chain)."""
    chain_fn = getattr(ssl_obj, "get_verified_chain", None)
    if callable(chain_fn):
        raw_chain = chain_fn()
        if raw_chain:
            return [bytes(item) for item in raw_chain]
    leaf = ssl_obj.getpeercert(binary_form=True)
    return [bytes(leaf)] if leaf else []


def verify_ssl_object_spki(
    ssl_obj: Any,
    expected_pins: Sequence[str],
) -> str:
    """Kiểm tra SPKI pin trực tiếp trên đối tượng TLS sau handshake."""
    chain = extract_peer_chain_der(ssl_obj)
    return verify_peer_spki_pins(chain, expected_pins)


@dataclass(frozen=True)
class TlsPinningConfig:
    """Cấu hình xác thực TLS & Certificate Pinning cho Cloud / Local Lab."""

    verify_tls: bool = True
    ca_bundle_path: str | None = None
    pinned_spki_sha256: tuple[str, ...] = ()
    pin_mode: PinMode = "ca_or_peer"

    def __post_init__(self) -> None:
        if self.pin_mode not in ("ca_or_peer", "strict_peer"):
            raise ValueError(f"Unsupported pin_mode: {self.pin_mode!r}")
        normalized = tuple(
            normalize_spki_pin(p) for p in self.pinned_spki_sha256 if p.strip()
        )
        object.__setattr__(self, "pinned_spki_sha256", normalized)
        if self.ca_bundle_path is not None:
            cleaned = self.ca_bundle_path.strip()
            object.__setattr__(
                self, "ca_bundle_path", cleaned if cleaned else None
            )
        if (
            self.verify_tls
            and self.pin_mode == "strict_peer"
            and not normalized
        ):
            raise CertificatePinningError(
                "TLS pin_mode 'strict_peer' requires at least one SPKI pin."
            )

    @property
    def has_custom_tls(self) -> bool:
        """True khi cần dùng SSLContext/Adapter tùy chỉnh (CA hoặc SPKI)."""
        return bool(self.ca_bundle_path or self.pinned_spki_sha256)

    @property
    def requires_peer_pin_check(self) -> bool:
        """True khi phải so khớp SPKI pin trên chuỗi chứng chỉ peer."""
        if not self.verify_tls or not self.pinned_spki_sha256:
            return False
        if self.pin_mode == "strict_peer":
            return True
        return self.ca_bundle_path is None

    @classmethod
    def for_letsencrypt_cloud(
        cls,
        *,
        ca_bundle_path: str | None = None,
        pinned_spki_sha256: Sequence[str] = LETS_ENCRYPT_ROOT_SPKI_PINS,
    ) -> "TlsPinningConfig":
        """Preset Cloud VPS Let's Encrypt (an toàn khi cert tự gia hạn)."""
        return cls(
            verify_tls=True,
            ca_bundle_path=ca_bundle_path,
            pinned_spki_sha256=tuple(pinned_spki_sha256),
            pin_mode="ca_or_peer",
        )

    @classmethod
    def for_local_lab_ca(
        cls,
        ca_bundle_path: str,
        *,
        pinned_spki_sha256: Sequence[str] = (),
        pin_mode: PinMode = "ca_or_peer",
    ) -> "TlsPinningConfig":
        """Preset Local Lab sử dụng chứng chỉ CA tự ký riêng."""
        return cls(
            verify_tls=True,
            ca_bundle_path=ca_bundle_path,
            pinned_spki_sha256=tuple(pinned_spki_sha256),
            pin_mode=pin_mode,
        )

    @classmethod
    def from_env(
        cls,
        env: Mapping[str, str] | None = None,
    ) -> "TlsPinningConfig":
        """Nạp cấu hình TLS pinning từ biến môi trường OGK_*."""
        source = os.environ if env is None else env
        raw_verify = str(source.get("OGK_VERIFY_TLS", "true")).strip().lower()
        verify_tls = raw_verify not in _FALSE_STRINGS
        raw_ca = source.get("OGK_CA_BUNDLE")
        ca_bundle = raw_ca.strip() if raw_ca and raw_ca.strip() else None
        raw_pins = str(source.get("OGK_TLS_SPKI_PINS", "")).strip()
        pins = tuple(p.strip() for p in raw_pins.split(",") if p.strip())
        raw_mode = (
            str(source.get("OGK_TLS_PIN_MODE", "ca_or_peer")).strip().lower()
            or "ca_or_peer"
        )
        if raw_mode not in ("ca_or_peer", "strict_peer"):
            raise ValueError(f"Unsupported OGK_TLS_PIN_MODE: {raw_mode!r}")
        pin_mode: PinMode = (
            "strict_peer" if raw_mode == "strict_peer" else "ca_or_peer"
        )
        if (
            verify_tls
            and ca_bundle is None
            and not pins
            and pin_mode == "ca_or_peer"
        ):
            pins = LETS_ENCRYPT_ROOT_SPKI_PINS
        return cls(
            verify_tls=verify_tls,
            ca_bundle_path=ca_bundle,
            pinned_spki_sha256=pins,
            pin_mode=pin_mode,
        )


def resolve_default_tls_config(
    tls_config: TlsPinningConfig | None = None,
    *,
    verify_tls: bool = True,
    env: Mapping[str, str] | None = None,
) -> TlsPinningConfig:
    """Ưu tiên TLS config chỉ định, OGK_* env hoặc mặc định Let's Encrypt."""
    if tls_config is not None:
        return tls_config
    if not verify_tls:
        return TlsPinningConfig(verify_tls=False)
    return TlsPinningConfig.from_env(env)


class PinnedSSLContext(ssl.SSLContext):
    """SSLContext kiểm tra SPKI SHA-256 ngay khi hoàn tất handshake TLS."""

    _pinned_spki: tuple[str, ...] = ()
    _verify_peer_pin: bool = False
    _pinned_via_ca_store: bool = False

    def wrap_socket(
        self, sock: Any, *args: Any, **kwargs: Any
    ) -> ssl.SSLSocket:
        ssl_sock = super().wrap_socket(sock, *args, **kwargs)
        if self._verify_peer_pin and self._pinned_spki:
            try:
                verify_ssl_object_spki(ssl_sock, self._pinned_spki)
            except Exception:
                ssl_sock.close()
                raise
        return ssl_sock


def build_ssl_context(config: TlsPinningConfig) -> PinnedSSLContext:
    """Khởi tạo SSLContext tối thiểu TLS 1.2 kèm CA bundle & SPKI pin."""
    ctx = PinnedSSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    if not config.verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx

    pinned_via_ca_store = False
    if config.ca_bundle_path is not None:
        if config.pinned_spki_sha256 and config.pin_mode == "ca_or_peer":
            verify_ca_bundle_pins(
                config.ca_bundle_path, config.pinned_spki_sha256
            )
            pinned_via_ca_store = True
        if not os.path.isfile(config.ca_bundle_path):
            raise CertificatePinningError(
                f"TLS CA bundle not found: {config.ca_bundle_path}"
            )
        ctx.load_verify_locations(cafile=config.ca_bundle_path)
    elif config.pinned_spki_sha256 and config.pin_mode == "ca_or_peer":
        matched_roots = find_pinned_root_certs_der(config.pinned_spki_sha256)
        if matched_roots:
            cadata = "\n".join(
                ssl.DER_cert_to_PEM_cert(der) for der in matched_roots
            )
            ctx.load_verify_locations(cadata=cadata)
            pinned_via_ca_store = True
        else:
            ctx.load_default_certs(ssl.Purpose.SERVER_AUTH)
    else:
        ctx.load_default_certs(ssl.Purpose.SERVER_AUTH)

    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    ctx._pinned_spki = config.pinned_spki_sha256
    ctx._pinned_via_ca_store = pinned_via_ca_store
    ctx._verify_peer_pin = (
        False if pinned_via_ca_store else config.requires_peer_pin_check
    )
    return ctx


class PinnedHTTPSAdapter(HTTPAdapter):
    """HTTPAdapter cho `requests` ép buộc SSLContext đã ghim CA/SPKI."""

    def __init__(self, tls_config: TlsPinningConfig, **kwargs: Any) -> None:
        self._tls_config = tls_config
        self._ssl_context = build_ssl_context(tls_config)
        super().__init__(**kwargs)

    def init_poolmanager(
        self,
        connections: int,
        maxsize: int,
        block: bool = False,
        **pool_kwargs: Any,
    ) -> None:
        pool_kwargs["ssl_context"] = self._ssl_context
        super().init_poolmanager(
            connections, maxsize, block=block, **pool_kwargs
        )

    def cert_verify(
        self, conn: Any, url: str, verify: Any, cert: Any
    ) -> None:
        conn.cert_reqs = (
            "CERT_REQUIRED" if self._tls_config.verify_tls else "CERT_NONE"
        )
        conn.ca_certs = None
        conn.ca_cert_dir = None


def build_pinned_requests_session(
    tls_config: TlsPinningConfig,
    *,
    trust_env: bool = False,
) -> requests.Session:
    """Tạo `requests.Session` gắn PinnedHTTPSAdapter (bỏ qua proxy env)."""
    session = requests.Session()
    session.trust_env = trust_env
    session.mount("https://", PinnedHTTPSAdapter(tls_config))
    return session


def verify_websocket_tls_pin(
    ws: Any,
    tls_config: TlsPinningConfig | None,
) -> str | None:
    """Xác minh SPKI pin sau handshake WSS; trả pin khớp hoặc None."""
    if tls_config is None or not tls_config.requires_peer_pin_check:
        return None
    transport = getattr(ws, "transport", None)
    ssl_obj = (
        transport.get_extra_info("ssl_object")
        if transport is not None
        else None
    )
    if ssl_obj is None:
        raise CertificatePinningError(
            "Unable to inspect SSL object on WSS connection for SPKI pinning."
        )
    if getattr(
        getattr(ssl_obj, "context", None), "_pinned_via_ca_store", False
    ):
        return None
    return verify_ssl_object_spki(ssl_obj, tls_config.pinned_spki_sha256)


def build_pinned_ws_connection_class(
    tls_config: TlsPinningConfig,
    *,
    base_cls: type[Any] | None = None,
) -> type[Any]:
    """Tạo ClientConnection kiểm định SPKI TRƯỚC khi gửi header HTTP."""
    if base_cls is None:
        from websockets.asyncio.client import ClientConnection

        parent_cls: type[Any] = ClientConnection
    else:
        parent_cls = base_cls

    class PinnedWSConnection(parent_cls):  # type: ignore[valid-type,misc]
        """Xác minh SPKI pin sau TLS handshake, trước HTTP Upgrade."""

        async def handshake(self, *args: Any, **kwargs: Any) -> Any:
            verify_websocket_tls_pin(self, tls_config)
            return await super().handshake(*args, **kwargs)

    return PinnedWSConnection
