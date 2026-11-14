"""Target and scope schemas."""

from datetime import datetime

from pydantic import BaseModel, Field, field_validator


class AuthorizationCreate(BaseModel):
    """Authorization confirmation input."""

    analyst_name: str = Field(..., min_length=2, description="Full name of authorized tester")
    confirmed: bool = Field(..., description="Explicit acknowledgement checkbox")
    authorization_basis: str = Field(
        default="Owner Consent",
        description="Legal basis: Owner Consent, Bug Bounty Program, Internal Security Audit, Client Pentest Contract",
    )
    permitted_methods: list[str] = Field(
        default_factory=lambda: ["passive_recon", "active_web", "api_probing"],
        description="Permitted assessment methods",
    )
    starts_at: datetime | None = None
    expires_at: datetime | None = None


class AuthorizationRecordResponse(BaseModel):
    """Authorization record details."""

    record_id: str
    analyst_name: str
    target_summary: str
    acknowledged_at: datetime
    assertion_text: str
    authorization_basis: str = "Owner Consent"
    permitted_methods: list[str] = Field(default_factory=list)
    starts_at: datetime | None = None
    expires_at: datetime | None = None


class TargetDefinitionResponse(BaseModel):
    """Target boundary definition."""

    raw_target: str
    normalized_url: str
    scheme: str
    hostname: str
    port: int
    path: str
    allow_subdomains: bool
    allow_private_network: bool
    allowed_ports: list[int]
    additional_hostnames: list[str] = Field(default_factory=list)
    wildcard_patterns: list[str] = Field(default_factory=list)
    excluded_patterns: list[str] = Field(default_factory=list)
    ip_ranges: list[str] = Field(default_factory=list)
    environment: str = "production"
    archived: bool = False


class TargetCreate(BaseModel):
    """Create a new assessment engagement and target."""

    program_id: str | None = Field(
        default=None,
        description="Optional parent bug bounty program ID.",
    )
    name: str = Field(
        ...,
        min_length=2,
        max_length=120,
        description="Concise engagement name, e.g. 'Production Portal Assessment' or 'Internal API Scope'",
    )
    description: str = Field(
        default="",
        max_length=500,
        description="Optional assessment purpose or scope details (up to 500 chars)",
    )
    raw_target: str = Field(
        ..., min_length=3, description="Target base URL, e.g. https://app.example.com"
    )
    allow_subdomains: bool = Field(
        default=False, description="Whether subdomains of target hostname are in scope"
    )
    allow_private_network: bool = Field(
        default=False,
        description="Enable local loopback and private network testing (for local development containers/labs)",
    )
    allowed_ports: list[int] = Field(
        default_factory=list, description="Additional permitted destination TCP ports"
    )
    additional_hostnames: list[str] = Field(
        default_factory=list,
        description="Additional authorized hostnames or subdomains in scope",
    )
    wildcard_patterns: list[str] = Field(
        default_factory=list,
        description="Wildcard hostname patterns, e.g. '*.example.com'",
    )
    excluded_patterns: list[str] = Field(
        default_factory=list,
        description="Explicitly excluded hosts, URLs, or path patterns",
    )
    ip_ranges: list[str] = Field(
        default_factory=list,
        description="Authorized IP CIDR blocks, e.g. '192.0.2.0/24'",
    )
    environment: str = Field(
        default="production",
        description="Assessment environment: production, staging, development, or local-lab",
    )
    analyst_name: str | None = Field(
        default=None, description="Optional immediate authorization acknowledgement"
    )
    authorization_basis: str = Field(
        default="Owner Consent",
        description="Legal basis: Owner Consent, Bug Bounty Program, Internal Security Audit, Client Pentest Contract",
    )
    permitted_methods: list[str] = Field(
        default_factory=lambda: ["passive_recon", "active_web", "api_probing"],
        description="Permitted assessment methods",
    )

    @field_validator("name")
    @classmethod
    def validate_name(cls, v: str) -> str:
        stripped = v.strip()
        if len(stripped) < 2:
            raise ValueError("Engagement name must be at least 2 characters.")
        if len(stripped) > 120:
            raise ValueError("Engagement name must not exceed 120 characters.")
        return stripped

    @field_validator("description")
    @classmethod
    def validate_description(cls, v: str) -> str:
        stripped = v.strip()
        if len(stripped) > 500:
            raise ValueError("Engagement description must not exceed 500 characters.")
        return stripped

    @field_validator("allowed_ports")
    @classmethod
    def validate_allowed_ports(cls, ports: list[int]) -> list[int]:
        for p in ports:
            if p < 1 or p > 65535:
                raise ValueError(
                    f"Port {p} is invalid. Destination ports must be integers between 1 and 65535."
                )
        return ports


class TargetResponse(BaseModel):
    """Full engagement response."""

    engagement_id: str
    program_id: str | None = None
    name: str
    description: str
    created_at: datetime
    status: str
    is_authorized: bool
    archived: bool = False
    target_definition: TargetDefinitionResponse
    authorization: AuthorizationRecordResponse | None = None
