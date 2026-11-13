"""Engine diagnostics and ScopeGuard live tester schemas."""

from pydantic import BaseModel, Field


class ScopeCheckRequest(BaseModel):
    """Test candidate URL against target scope boundaries."""

    target_url: str = Field(..., description="Target base URL")
    candidate_url: str = Field(..., description="Candidate URL to evaluate")
    allow_subdomains: bool = False
    allow_private_network: bool = False
    allowed_ports: list[int] = Field(default_factory=list)


class ScopeCheckResponse(BaseModel):
    """Scope verification outcome."""

    allowed: bool
    reason: str
    target_hostname: str
    candidate_hostname: str
    candidate_port: int
    is_private_ip: bool = False
    is_cloud_metadata: bool = False


class DiagnosticsHealthResponse(BaseModel):
    """Diagnostic system health."""

    status: str = "HEALTHY"
    version: str = "2.0.0"
    engine: str = "BountyPilot AppSec Defensive Core"
    database_ok: bool = True
    total_engagements: int
    total_findings: int
    total_endpoints: int
    rate_limiting_enforced: bool = True
    dns_rebinding_defense: bool = True
    ssrf_defense: bool = True
