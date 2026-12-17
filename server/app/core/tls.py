"""
Gia cố TLS 1.2+ & sinh CA tự ký cho Local Lab kèm thông số SPKI/CA (F5).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import json
import ssl
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from server.app.core.config import ROOT_DIR, Settings, settings

LETS_ENCRYPT_ROOT_SPKI_PINS: tuple[str, ...] = (
    "sha256/C5+lpZ7tcVwmwQIMcRtPbsQtWLABXhQzejna0wHFr8M=",
    "sha256/diGVwiVYbubAI3RW4hB9xU8e/CH2GnkuvVFZE8zmgzI=",
)

DEFAULT_TLS_CIPHERS: str = (
    "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305"
)


def compute_cert_spki_pin(cert_der: bytes) -> str:
    """Tính pin SPKI SHA-256 chuẩn 'sha256/<base64>' từ chứng chỉ DER."""
    cert = x509.load_der_x509_certificate(cert_der)
    spki_der = cert.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    digest = hashlib.sha256(spki_der).digest()
    return "sha256/" + base64.b64encode(digest).decode("ascii")


def _build_san_extension(
    san_hosts: Sequence[str],
) -> x509.SubjectAlternativeName:
    entries: list[x509.GeneralName] = []
    for raw in dict.fromkeys(h.strip() for h in san_hosts if h.strip()):
        try:
            entries.append(x509.IPAddress(ipaddress.ip_address(raw)))
        except ValueError:
            entries.append(x509.DNSName(raw))
    if not entries:
        raise ValueError("Cần tối thiểu 1 địa chỉ IP hoặc hostname cho SAN.")
    return x509.SubjectAlternativeName(entries)


def generate_local_lab_ca_bundle(
    output_dir: Path | str,
    *,
    san_hosts: Sequence[str] = ("127.0.0.1", "localhost"),
    leaf_days: int = 365,
) -> dict[str, Any]:
    """Sinh Root CA + SAN Server cert cho Local Lab và xuất pin SPKI."""
    target_dir = Path(output_dir).resolve()
    target_dir.mkdir(parents=True, exist_ok=True)
    san_ext = _build_san_extension(san_hosts)
    now = datetime.now(UTC)

    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "OpenGuard Local Root CA")]
    )
    ca_ski = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=0), critical=True
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(ca_ski, critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(
                ca_ski
            ),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "OpenGuard Local Server")]
    )
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(ca_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=leaf_days))
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None), critical=True
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(
                ca_ski
            ),
            critical=False,
        )
        .add_extension(san_ext, critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    leaf_pem = leaf_cert.public_bytes(serialization.Encoding.PEM)
    key_pem = leaf_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )

    ca_path = target_dir / "ca.pem"
    fullchain_path = target_dir / "server_fullchain.pem"
    key_path = target_dir / "server.key"
    ca_path.write_bytes(ca_pem)
    fullchain_path.write_bytes(leaf_pem + ca_pem)
    key_path.write_bytes(key_pem)

    return {
        "ca_cert_path": str(ca_path),
        "fullchain_path": str(fullchain_path),
        "server_key_path": str(key_path),
        "ca_spki_pin": compute_cert_spki_pin(
            ca_cert.public_bytes(serialization.Encoding.DER)
        ),
        "leaf_spki_pin": compute_cert_spki_pin(
            leaf_cert.public_bytes(serialization.Encoding.DER)
        ),
        "letsencrypt_root_pins": list(LETS_ENCRYPT_ROOT_SPKI_PINS),
    }


def build_uvicorn_tls_kwargs(cfg: Settings | None = None) -> dict[str, Any]:
    """Tạo tham số TLS 1.2+ cho `uvicorn.run` khi cấu hình chứng chỉ Local."""
    active_cfg = settings if cfg is None else cfg
    certfile = active_cfg.SSL_CERTFILE
    keyfile = active_cfg.SSL_KEYFILE
    if not certfile and not keyfile:
        return {}
    if not certfile or not keyfile:
        raise ValueError(
            "Cần khai báo đồng thời OGK_SSL_CERTFILE và OGK_SSL_KEYFILE."
        )
    for path_str in (certfile, keyfile, active_cfg.SSL_CA_CERTS):
        if path_str is not None and not Path(path_str).is_file():
            raise FileNotFoundError(f"Không tìm thấy tệp TLS: {path_str}")

    min_tls_version = (
        ssl.TLSVersion.TLSv1_3
        if active_cfg.TLS_MIN_VERSION == "TLSv1.3"
        else ssl.TLSVersion.TLSv1_2
    )

    def _ssl_context_factory(
        _config: Any,
        default_factory: Callable[[], ssl.SSLContext],
    ) -> ssl.SSLContext:
        ctx = default_factory()
        ctx.minimum_version = min_tls_version
        return ctx

    kwargs: dict[str, Any] = {
        "ssl_certfile": certfile,
        "ssl_keyfile": keyfile,
        "ssl_version": ssl.PROTOCOL_TLS_SERVER,
        "ssl_ciphers": DEFAULT_TLS_CIPHERS,
        "ssl_context_factory": _ssl_context_factory,
    }
    if active_cfg.SSL_CA_CERTS is not None:
        kwargs["ssl_ca_certs"] = active_cfg.SSL_CA_CERTS
    return kwargs


def main(argv: Sequence[str] | None = None) -> int:
    """CLI sinh CA tự ký Local Lab và in thông số SPKI/CA cho Agent."""
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--out-dir", default=str(ROOT_DIR / "server" / "certs")
    )
    parser.add_argument("--san", action="append", dest="sans", default=None)
    args = parser.parse_args(list(argv) if argv is not None else None)
    sans = tuple(args.sans) if args.sans else ("127.0.0.1", "localhost")
    info = generate_local_lab_ca_bundle(args.out_dir, san_hosts=sans)
    print(json.dumps(info, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
