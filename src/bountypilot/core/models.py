"""Core domain models for BountyPilot."""

import uuid
from datetime import UTC, datetime

from pydantic import BaseModel, Field

from bountypilot.core.enums import AuditEventType


def utc_now() -> datetime:
    """Return current UTC timestamp."""
    return datetime.now(UTC)


def generate_uuid() -> str:
    """Generate a unique ID."""
    return str(uuid.uuid4())


def classify_target_environment(target: str, current_env: str | None = None) -> str:
    """Classify target environment, ensuring loopback targets are never misclassified as production."""
    import urllib.parse

    cleaned_target = target.strip().lower()
    if "://" in cleaned_target:
        try:
            parsed = urllib.parse.urlsplit(cleaned_target)
            hostname = parsed.hostname or cleaned_target
        except Exception:
            hostname = cleaned_target
    else:
        hostname = cleaned_target.split(":")[0].split("/")[0]

    is_loopback = hostname in ("localhost", "127.0.0.1", "::1") or hostname.startswith("127.")

    if is_loopback:
        return "local-lab"

    if current_env:
        cleaned = current_env.strip().lower()
        if cleaned in ("production", "staging", "development", "local-lab"):
            return cleaned

    return "production"


class Program(BaseModel):
    """Bug bounty or security assessment program."""

    program_id: str = Field(default_factory=generate_uuid)
    name: str
    description: str = ""
    platform: str = "HackerOne"
    policy_url: str | None = None
    contact_email: str | None = None
    created_at: datetime = Field(default_factory=utc_now)
    owner_id: str = "default_analyst"


class TargetDefinition(BaseModel):
    """Normalized target scope definition."""

    raw_target: str
    normalized_url: str
    scheme: str
    hostname: str
    port: int
    path: str = "/"
    allow_subdomains: bool = False
    allow_private_network: bool = False
    allowed_ports: list[int] = Field(default_factory=list)
    additional_hostnames: list[str] = Field(default_factory=list)
    wildcard_patterns: list[str] = Field(default_factory=list)
    excluded_patterns: list[str] = Field(default_factory=list)
    ip_ranges: list[str] = Field(default_factory=list)
    environment: str = Field(default="production")
    archived: bool = False


class AuthorizationRecord(BaseModel):
    """Analyst's explicit assertion of authorization."""

    record_id: str = Field(default_factory=generate_uuid)
    analyst_name: str
    target_summary: str
    acknowledged_at: datetime = Field(default_factory=utc_now)
    assertion_text: str = Field(
        default=(
            "I explicitly confirm that I am authorized to conduct defensive security testing "
            "against this target application, and that all testing will remain strictly within "
            "the approved engagement scope."
        )
    )
    authorization_basis: str = Field(default="Owner Consent")
    permitted_methods: list[str] = Field(
        default_factory=lambda: ["passive_recon", "active_web", "api_probing"]
    )
    starts_at: datetime | None = None
    expires_at: datetime | None = None
    revoked: bool = False
    revoked_at: datetime | None = None
    revocation_reason: str | None = None


class AuditEvent(BaseModel):
    """Immutable log entry for engagement audit history."""

    event_id: str = Field(default_factory=generate_uuid)
    engagement_id: str
    event_type: AuditEventType
    timestamp: datetime = Field(default_factory=utc_now)
    description: str
    details: dict[str, object] = Field(default_factory=dict)
