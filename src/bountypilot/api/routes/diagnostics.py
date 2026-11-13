"""Engine diagnostics and ScopeGuard live tester routes."""

import contextlib
import ipaddress
from urllib.parse import urlparse

from fastapi import APIRouter, Depends

from bountypilot.api.database import get_repository
from bountypilot.api.schemas.auth import UserResponse
from bountypilot.api.schemas.diagnostics import (
    DiagnosticsHealthResponse,
    ScopeCheckRequest,
    ScopeCheckResponse,
)
from bountypilot.api.security import get_current_analyst, rate_limit_guard
from bountypilot.core.config import get_app_config
from bountypilot.scope.guard import ScopeGuard
from bountypilot.scope.ip_guard import is_cloud_metadata_hostname
from bountypilot.storage.repository import Repository

router = APIRouter(prefix="/diagnostics", tags=["Engine Diagnostics"])


@router.post("/scope-check", response_model=ScopeCheckResponse)
def test_scope_guard(
    payload: ScopeCheckRequest,
    analyst: UserResponse = Depends(get_current_analyst),
    _rate_limit: None = Depends(rate_limit_guard),
) -> ScopeCheckResponse:
    """Evaluate candidate URL against target scope boundaries in real-time."""
    guard = ScopeGuard(
        target_url=payload.target_url,
        allow_subdomains=payload.allow_subdomains,
        allow_private_network=payload.allow_private_network,
        allowed_ports=payload.allowed_ports,
    )

    parsed = urlparse(payload.candidate_url)
    candidate_host = parsed.hostname or ""
    candidate_port = parsed.port or (443 if parsed.scheme == "https" else 80)

    is_cloud = is_cloud_metadata_hostname(candidate_host)
    is_priv = False
    with contextlib.suppress(Exception):
        is_priv = ipaddress.ip_address(candidate_host).is_private

    decision = guard.validate_url(payload.candidate_url)
    parsed_target = urlparse(payload.target_url)

    config = get_app_config()
    is_admin = analyst.role == "admin" and not config.is_production

    if not is_admin:
        # Sanitize diagnostic details for customers to prevent internal network reconnaissance
        sanitized_reason = (
            "Candidate URL is within authorized scope."
            if decision.is_allowed
            else "Target is outside authorized assessment scope."
        )
        return ScopeCheckResponse(
            allowed=decision.is_allowed,
            reason=sanitized_reason,
            target_hostname=parsed_target.hostname or "",
            candidate_hostname=candidate_host,
            candidate_port=candidate_port,
            is_private_ip=False,
            is_cloud_metadata=False,
        )

    return ScopeCheckResponse(
        allowed=decision.is_allowed,
        reason=decision.reason,
        target_hostname=parsed_target.hostname or "",
        candidate_hostname=candidate_host,
        candidate_port=candidate_port,
        is_private_ip=is_priv,
        is_cloud_metadata=is_cloud,
    )


@router.get("/health", response_model=DiagnosticsHealthResponse)
def check_engine_health(
    analyst: UserResponse = Depends(get_current_analyst),
    _rate_limit: None = Depends(rate_limit_guard),
    repo: Repository = Depends(get_repository),
) -> DiagnosticsHealthResponse:
    """Retrieve operational health and sanitized tenant-scoped boundary telemetry."""
    config = get_app_config()
    if analyst.role == "admin" and not config.is_production:
        engagements = repo.list_engagements()
        findings = repo.get_all_findings()
        total_endpoints = sum(len(repo.get_endpoints(e.engagement_id)) for e in engagements)
    else:
        # Redact global platform totals: only report the caller's tenant-scoped metrics
        engagements = repo.list_engagements(owner_id=analyst.username)
        findings = [f for e in engagements for f in repo.get_findings(e.engagement_id)]
        total_endpoints = sum(len(repo.get_endpoints(e.engagement_id)) for e in engagements)

    return DiagnosticsHealthResponse(
        status="HEALTHY",
        version="2.0.0",
        engine="BountyPilot AppSec Defensive Core",
        database_ok=True,
        total_engagements=len(engagements),
        total_findings=len(findings),
        total_endpoints=total_endpoints,
        rate_limiting_enforced=True,
        dns_rebinding_defense=True,
        ssrf_defense=True,
    )
