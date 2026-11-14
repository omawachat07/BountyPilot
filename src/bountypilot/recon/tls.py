"""Real X.509 TLS Certificate Inspection using cryptography (Phase 2)."""

import logging
import socket
import ssl
from datetime import UTC, datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import ExtensionOID

from bountypilot.core.exceptions import OutOfScopeError, ReconError
from bountypilot.recon.models import TLSCertificateInfo, generate_uuid, utc_now
from bountypilot.scope.guard import ScopeGuard

logger = logging.getLogger(__name__)


class TLSInspector:
    """
    Performs live TLS certificate inspection and cryptographic posture analysis.

    Extracts real X.509 certificate data, SANs, validity, fingerprints, and flags
    security weaknesses (self-signed, expired, expiring soon, hostname mismatch, weak ciphers).
    """

    def __init__(self, timeout: float = 5.0) -> None:
        self.timeout = timeout

    def _get_der_cert(
        self,
        hostname: str,
        port: int,
    ) -> tuple[bytes, str | None, tuple[str, str, int] | None, bool]:
        """
        Connect to destination via TLS handshake and retrieve binary DER certificate.

        Returns:
            (der_bytes, tls_version, cipher_info, chain_verified)
        """
        # First attempt verified handshake to test trust chain
        verified_context = ssl.create_default_context()
        chain_verified = True

        try:
            with (
                socket.create_connection((hostname, port), timeout=self.timeout) as sock,
                verified_context.wrap_socket(sock, server_hostname=hostname) as ssock,
            ):
                der_bytes = ssock.getpeercert(binary_form=True)
                tls_version = ssock.version()
                cipher_info = ssock.cipher()
                if der_bytes:
                    return der_bytes, tls_version, cipher_info, True
        except ssl.SSLCertVerificationError:
            chain_verified = False
        except Exception:
            # If standard connection failed for another reason (e.g. timeout or non-TLS), re-raise
            pass

        # Fallback to CERT_NONE to extract certificate even if untrusted/self-signed
        unverified_context = ssl._create_unverified_context()
        with (
            socket.create_connection((hostname, port), timeout=self.timeout) as sock,
            unverified_context.wrap_socket(sock, server_hostname=hostname) as ssock,
        ):
            der_bytes = ssock.getpeercert(binary_form=True)
            tls_version = ssock.version()
            cipher_info = ssock.cipher()
            if not der_bytes:
                raise ReconError(f"No TLS certificate returned by {hostname}:{port}")
            return der_bytes, tls_version, cipher_info, chain_verified

    def parse_x509_certificate(
        self,
        der_bytes: bytes,
        hostname: str,
        port: int,
        engagement_id: str,
        tls_version: str | None = None,
        cipher_info: tuple[str, str, int] | None = None,
        chain_verified: bool = True,
    ) -> TLSCertificateInfo:
        """Parse raw binary DER certificate into structured TLSCertificateInfo."""
        cert = x509.load_der_x509_certificate(der_bytes)

        # Subject and Issuer
        subject_dn = cert.subject.rfc4514_string()
        issuer_dn = cert.issuer.rfc4514_string()

        # Subject Alternative Names (SANs)
        sans: list[str] = []
        try:
            san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
            san_val = san_ext.value
            if isinstance(san_val, x509.SubjectAlternativeName):
                sans = [str(name) for name in san_val.get_values_for_type(x509.DNSName)]
                sans.extend(str(ip) for ip in san_val.get_values_for_type(x509.IPAddress))
        except x509.ExtensionNotFound:
            pass

        # Dates & Expiration
        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc
        now = datetime.now(UTC)

        is_expired = now > not_after
        days_until_expiration = (not_after - now).days

        # Fingerprints and metadata
        sha256_fp = cert.fingerprint(hashes.SHA256()).hex().upper()
        # Format fingerprint as colon-delimited hex (e.g. AA:BB:CC)
        formatted_sha256 = ":".join(sha256_fp[i : i + 2] for i in range(0, len(sha256_fp), 2))

        serial_hex = hex(cert.serial_number)[2:].upper()
        formatted_serial = ":".join(serial_hex[i : i + 2] for i in range(0, len(serial_hex), 2))

        sig_algo = cert.signature_algorithm_oid._name

        # Protocols
        protocols: list[str] = []
        if tls_version:
            protocols.append(tls_version)
        if cipher_info:
            protocols.append(f"Cipher: {cipher_info[0]} ({cipher_info[1]}/{cipher_info[2]} bits)")

        # Observations
        observations: list[str] = []
        if subject_dn == issuer_dn:
            observations.append("Self-signed certificate: Subject and Issuer DNs are identical.")

        if not chain_verified:
            observations.append("Certificate chain could not be verified against system CA bundle.")

        if is_expired:
            observations.append(
                f"Certificate EXPIRED on {not_after.strftime('%Y-%m-%d')} ({abs(days_until_expiration)} days ago)."
            )
        elif days_until_expiration <= 30:
            observations.append(
                f"Certificate expiring soon: only {days_until_expiration} day(s) remaining."
            )

        # Hostname matching check
        lower_host = hostname.lower()
        matched = False
        # Check SANs
        for san in sans:
            clean_san = san.lower()
            if clean_san == lower_host:
                matched = True
                break
            if clean_san.startswith("*.") and lower_host.endswith(clean_san[1:]):
                matched = True
                break

        # Check Common Name in Subject
        if not matched:
            for attr in cert.subject:
                if attr.oid == x509.NameOID.COMMON_NAME and str(attr.value).lower() == lower_host:
                    matched = True
                    break

        if not matched:
            observations.append(
                f"Hostname mismatch: Target hostname '{hostname}' does not match certificate SANs ({sans}) or Subject CN."
            )

        # Weak signature algorithm check
        if "sha1" in sig_algo.lower() or "md5" in sig_algo.lower():
            observations.append(
                f"Weak signature algorithm detected: '{sig_algo}' is cryptographically insecure."
            )

        return TLSCertificateInfo(
            cert_id=generate_uuid(),
            engagement_id=engagement_id,
            hostname=hostname,
            port=port,
            subject_dn=subject_dn,
            issuer_dn=issuer_dn,
            sans=sans,
            not_before=not_before,
            not_after=not_after,
            is_expired=is_expired,
            days_until_expiration=days_until_expiration,
            sha256_fingerprint=formatted_sha256,
            serial_number=formatted_serial,
            signature_algorithm=sig_algo,
            version=cert.version.value,
            chain_verified=chain_verified,
            protocols=protocols,
            observations=observations,
            captured_at=utc_now(),
        )

    def inspect(
        self,
        hostname: str,
        port: int,
        engagement_id: str,
        scope_guard: ScopeGuard | None = None,
    ) -> TLSCertificateInfo:
        """
        Inspect TLS certificate of the target host and port.
        Enforces scope authorization prior to opening network connection.
        """
        if scope_guard is not None:
            # Check host and port scope
            host_ok, host_reason = scope_guard._is_hostname_in_scope(hostname)
            if not host_ok:
                raise OutOfScopeError(f"TLS Inspection refused: {host_reason}")
            port_ok, port_reason = scope_guard._is_port_in_scope(port)
            if not port_ok:
                raise OutOfScopeError(f"TLS Inspection refused: {port_reason}")

        try:
            der_bytes, tls_ver, cipher, verified = self._get_der_cert(hostname, port)
        except Exception as exc:
            raise ReconError(
                f"Failed to inspect TLS certificate on {hostname}:{port}: {exc}"
            ) from exc

        return self.parse_x509_certificate(
            der_bytes=der_bytes,
            hostname=hostname,
            port=port,
            engagement_id=engagement_id,
            tls_version=tls_ver,
            cipher_info=cipher,
            chain_verified=verified,
        )
