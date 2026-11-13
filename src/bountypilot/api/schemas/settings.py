"""System settings and limit definitions."""

from pydantic import BaseModel


class SystemSettingsResponse(BaseModel):
    """Active engine boundaries, limits, and security configuration."""

    version: str = "2.0.0"
    permitted_http_methods: list[str] = ["GET", "HEAD", "OPTIONS"]
    default_max_depth: int = 2
    default_max_pages: int = 50
    default_rate_limit_rps: float = 1.0
    max_rate_limit_rps: float = 5.0
    timeout_seconds: float = 10.0
    max_response_bytes: int = 1_048_576  # 1MB
    cloud_metadata_blocked: list[str] = [
        "169.254.169.254",
        "metadata.google.internal",
        "100.100.100.200",
        "fd00:ec2::254",
    ]
    redacted_headers: list[str] = [
        "Authorization",
        "Cookie",
        "Set-Cookie",
        "X-Api-Key",
        "Proxy-Authorization",
        "Token",
    ]
