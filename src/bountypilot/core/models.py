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
    environment: str = Field(default="production")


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


class AuditEvent(BaseModel):
    """Immutable log entry for engagement audit history."""

    event_id: str = Field(default_factory=generate_uuid)
    engagement_id: str
    event_type: AuditEventType
    timestamp: datetime = Field(default_factory=utc_now)
    description: str
    details: dict[str, object] = Field(default_factory=dict)
