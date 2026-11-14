"""URL normalization and parsing utility for strict scope enforcement."""

import re
import urllib.parse
from dataclasses import dataclass

import idna

from bountypilot.core.exceptions import InvalidTargetError, ProhibitedSchemeError


@dataclass(frozen=True)
class NormalizedURL:
    """Immutable representation of a normalized target URL."""

    scheme: str
    hostname: str
    port: int
    path: str
    query: str
    raw: str

    @property
    def origin(self) -> str:
        """Origin string consisting of scheme, hostname, and port."""
        if (self.scheme == "http" and self.port == 80) or (
            self.scheme == "https" and self.port == 443
        ):
            return f"{self.scheme}://{self.hostname}"
        return f"{self.scheme}://{self.hostname}:{self.port}"

    @property
    def url(self) -> str:
        """Canonical URL without fragment."""
        base = self.origin + self.path
        if self.query:
            return f"{base}?{self.query}"
        return base


def normalize_target_url(url_string: str) -> NormalizedURL:
    """
    Parse and strictly validate a URL string.

    Rules:
    - Scheme must be strictly http or https.
    - Userinfo (username/password) is forbidden.
    - Hostname is converted to lowercase and IDNA encoded.
    - Port is determined (default 80 for http, 443 for https).
    - Path defaults to '/' if empty.
    - Fragments are removed.
    - Query parameters are preserved without fragments.
    """
    cleaned = url_string.strip()
    if not cleaned:
        raise InvalidTargetError("URL string cannot be empty.")

    # Reject explicit userinfo in URL format
    if "@" in cleaned:
        # Check if @ appears before the path query
        prefix = cleaned.split("/", 3)[2] if cleaned.count("/") >= 2 else cleaned
        if "@" in prefix:
            raise InvalidTargetError(
                "URLs containing embedded userinfo (credentials) are strictly prohibited."
            )

    try:
        parsed = urllib.parse.urlsplit(cleaned)
    except Exception as exc:
        raise InvalidTargetError(f"Malformed URL: {exc}") from exc

    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ProhibitedSchemeError(
            f"Unsupported scheme '{parsed.scheme}'. Only HTTP and HTTPS are permitted."
        )

    if parsed.username or parsed.password:
        raise InvalidTargetError(
            "URLs containing embedded userinfo (credentials) are strictly prohibited."
        )

    hostname = parsed.hostname
    if not hostname:
        raise InvalidTargetError("Target URL must include a valid hostname or IP address.")

    # IDNA encode hostname (e.g. for internationalized domain names)
    try:
        hostname = idna.encode(hostname.lower()).decode("ascii")
    except Exception as exc:
        raise InvalidTargetError(f"Invalid domain name or IDNA encoding error: {exc}") from exc

    # Port normalization
    try:
        parsed_port = parsed.port
    except ValueError as exc:
        raise InvalidTargetError(f"Invalid port number: {exc}") from exc

    if parsed_port is not None:
        port = parsed_port
        if not (1 <= port <= 65535):
            raise InvalidTargetError(f"Invalid port number: {port}")
    else:
        port = 80 if scheme == "http" else 443

    # Normalize path (must start with /)
    raw_path = parsed.path
    path = "/" if not raw_path else re.sub(r"/+", "/", raw_path)

    query = parsed.query

    return NormalizedURL(
        scheme=scheme,
        hostname=hostname,
        port=port,
        path=path,
        query=query,
        raw=cleaned,
    )
