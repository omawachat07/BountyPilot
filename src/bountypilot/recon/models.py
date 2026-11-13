"""Domain models for BountyPilot Reconnaissance Engine (Phase 2)."""

import uuid
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field

from bountypilot.core.enums import Confidence


def utc_now() -> datetime:
    """Return current UTC timestamp."""
    return datetime.now(UTC)


def generate_uuid() -> str:
    """Generate a unique ID."""
    return str(uuid.uuid4())


class DNSRecord(BaseModel):
    """Individual DNS record observed during reconnaissance."""

    record_id: str = Field(default_factory=generate_uuid)
    engagement_id: str
    target_id: str
    query_type: str
    hostname: str
    record_value: str
    ttl: int | None = None
    provenance: str = "native_dnspython"
    queried_at: datetime = Field(default_factory=utc_now)
    raw_response: dict[str, Any] = Field(default_factory=dict)


class DNSObservation(BaseModel):
    """High-level security observation derived from DNS analysis (SPF, DMARC, AXFR)."""

    observation_id: str = Field(default_factory=generate_uuid)
    engagement_id: str
    domain: str
    observation_type: str
    status: str
    summary: str
    details: dict[str, Any] = Field(default_factory=dict)
    recorded_at: datetime = Field(default_factory=utc_now)


class DNSReconResult(BaseModel):
    """Consolidated result of a DNS reconnaissance query batch."""

    records: list[DNSRecord] = Field(default_factory=list)
    observations: list[DNSObservation] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


class TLSCertificateInfo(BaseModel):
    """Detailed X.509 certificate and transport inspection result."""

    cert_id: str = Field(default_factory=generate_uuid)
    engagement_id: str
    hostname: str
    port: int = 443
    subject_dn: str
    issuer_dn: str
    sans: list[str] = Field(default_factory=list)
    not_before: datetime
    not_after: datetime
    is_expired: bool = False
    days_until_expiration: int
    sha256_fingerprint: str
    serial_number: str
    signature_algorithm: str
    version: int = 3
    chain_verified: bool = True
    protocols: list[str] = Field(default_factory=list)
    observations: list[str] = Field(default_factory=list)
    captured_at: datetime = Field(default_factory=utc_now)


class DiscoveredAsset(BaseModel):
    """Passive or user-imported host asset discovered during reconnaissance."""

    asset_id: str = Field(default_factory=generate_uuid)
    engagement_id: str
    hostname: str
    source: str
    verification_status: str = "unverified"
    resolved_ips: list[str] = Field(default_factory=list)
    is_in_scope: bool = False
    scope_reason: str = ""
    discovered_at: datetime = Field(default_factory=utc_now)


class PortServiceInfo(BaseModel):
    """Port connectivity and service observation for an authorized destination."""

    service_id: str = Field(default_factory=generate_uuid)
    engagement_id: str
    hostname: str
    ip_address: str
    port: int
    protocol: str = "tcp"
    state: str
    service_name: str = "unknown"
    banner: str | None = None
    probe_evidence: str | None = None
    discovered_at: datetime = Field(default_factory=utc_now)


class TechnologyFingerprint(BaseModel):
    """Identified technology component with confidence rating and evidence."""

    fingerprint_id: str = Field(default_factory=generate_uuid)
    engagement_id: str
    url: str
    tech_name: str
    category: str
    version: str | None = None
    confidence: Confidence = Confidence.HIGH
    evidence_source: str
    evidence_snippet: str
    discovered_at: datetime = Field(default_factory=utc_now)


class ReconSummary(BaseModel):
    """Aggregated reconnaissance summary for an engagement."""

    engagement_id: str
    dns_records: list[DNSRecord] = Field(default_factory=list)
    dns_observations: list[DNSObservation] = Field(default_factory=list)
    tls_certificates: list[TLSCertificateInfo] = Field(default_factory=list)
    discovered_assets: list[DiscoveredAsset] = Field(default_factory=list)
    port_services: list[PortServiceInfo] = Field(default_factory=list)
    technologies: list[TechnologyFingerprint] = Field(default_factory=list)
    completed_at: datetime = Field(default_factory=utc_now)
