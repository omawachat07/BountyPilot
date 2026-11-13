"""Unit tests for Real X.509 TLS Certificate Inspection (Phase 2)."""

import datetime

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding

from bountypilot.core.exceptions import OutOfScopeError
from bountypilot.core.models import TargetDefinition
from bountypilot.recon.tls import TLSInspector
from bountypilot.scope.guard import ScopeGuard


def _generate_test_cert_der(
    common_name: str,
    issuer_name: str,
    sans: list[str],
    days_valid: int = 365,
    is_expired: bool = False,
    hash_algorithm: hashes.HashAlgorithm | None = None,
) -> bytes:
    """Helper generating in-memory binary DER X.509 test certificate."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, common_name)])
    issuer = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, issuer_name)])

    now = datetime.datetime.now(datetime.UTC)
    if is_expired:
        not_before = now - datetime.timedelta(days=60)
        not_after = now - datetime.timedelta(days=10)
    else:
        not_before = now - datetime.timedelta(days=1)
        not_after = now + datetime.timedelta(days=days_valid)

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(123456789)
        .not_valid_before(not_before)
        .not_valid_after(not_after)
    )

    if sans:
        san_objs = [x509.DNSName(s) for s in sans]
        builder = builder.add_extension(x509.SubjectAlternativeName(san_objs), critical=False)

    algo = hash_algorithm or hashes.SHA256()
    cert = builder.sign(private_key=key, algorithm=algo)
    return cert.public_bytes(Encoding.DER)


def test_tls_inspector_parses_valid_cert() -> None:
    """Verify TLSInspector correctly extracts subject, issuer, SANs, and SHA256 fingerprint."""
    inspector = TLSInspector()
    der = _generate_test_cert_der(
        common_name="portal.example.com",
        issuer_name="DigiCert Global Root CA",
        sans=["portal.example.com", "api.example.com"],
        days_valid=90,
    )

    info = inspector.parse_x509_certificate(
        der_bytes=der,
        hostname="portal.example.com",
        port=443,
        engagement_id="eng_test",
        tls_version="TLSv1.3",
        cipher_info=("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256),
        chain_verified=True,
    )

    assert "CN=portal.example.com" in info.subject_dn
    assert "DigiCert Global Root CA" in info.issuer_dn
    assert "portal.example.com" in info.sans
    assert "api.example.com" in info.sans
    assert not info.is_expired
    assert info.days_until_expiration > 80
    assert len(info.sha256_fingerprint.split(":")) == 32
    assert info.protocols == ["TLSv1.3", "Cipher: TLS_AES_256_GCM_SHA384 (TLSv1.3/256 bits)"]


def test_tls_inspector_flags_self_signed() -> None:
    """Verify self-signed certificate (subject == issuer) is flagged."""
    inspector = TLSInspector()
    der = _generate_test_cert_der(
        common_name="localhost",
        issuer_name="localhost",
        sans=["localhost"],
        days_valid=30,
    )

    info = inspector.parse_x509_certificate(
        der_bytes=der,
        hostname="localhost",
        port=8443,
        engagement_id="eng_test",
        chain_verified=False,
    )

    assert any("Self-signed" in obs for obs in info.observations)
    assert any("Certificate chain could not be verified" in obs for obs in info.observations)


def test_tls_inspector_flags_expired() -> None:
    """Verify expired certificate is identified."""
    inspector = TLSInspector()
    der = _generate_test_cert_der(
        common_name="expired.example.com",
        issuer_name="CA Root",
        sans=["expired.example.com"],
        is_expired=True,
    )

    info = inspector.parse_x509_certificate(
        der_bytes=der,
        hostname="expired.example.com",
        port=443,
        engagement_id="eng_test",
    )

    assert info.is_expired is True
    assert any("EXPIRED" in obs for obs in info.observations)


def test_tls_inspector_flags_hostname_mismatch() -> None:
    """Verify certificate issued for another domain triggers hostname mismatch observation."""
    inspector = TLSInspector()
    der = _generate_test_cert_der(
        common_name="internal-auth.net",
        issuer_name="CA Root",
        sans=["internal-auth.net"],
        days_valid=60,
    )

    info = inspector.parse_x509_certificate(
        der_bytes=der,
        hostname="target.example.com",
        port=443,
        engagement_id="eng_test",
    )

    assert any("Hostname mismatch" in obs for obs in info.observations)


def test_tls_scope_guard_enforcement() -> None:
    """Verify TLS inspector asserts destination host and port are strictly in scope."""
    target = TargetDefinition(
        raw_target="https://target.local:443",
        normalized_url="https://target.local:443/",
        scheme="https",
        hostname="target.local",
        port=443,
        allowed_ports=[443],
    )
    guard = ScopeGuard(target_url=target.normalized_url, allowed_ports=[443])
    inspector = TLSInspector()

    # Out of scope port (8443 not allowed)
    with pytest.raises(OutOfScopeError):
        inspector.inspect("target.local", 8443, "eng_1", scope_guard=guard)

    # Out of scope host
    with pytest.raises(OutOfScopeError):
        inspector.inspect("attacker.com", 443, "eng_1", scope_guard=guard)
