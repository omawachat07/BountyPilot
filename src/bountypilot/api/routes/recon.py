"""Reconnaissance endpoints for DNS, TLS, assets, ports, and technologies (Phase 2)."""

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from bountypilot.api.database import get_repository
from bountypilot.api.schemas.auth import UserResponse
from bountypilot.api.security import get_current_analyst, rate_limit_guard
from bountypilot.core.exceptions import AuthorizationError, RecordNotFoundError, ScopeError
from bountypilot.recon.adapters import (
    AdapterSecurityEnforcer,
    ToolRegistry,
)
from bountypilot.recon.models import ReconSummary
from bountypilot.recon.orchestrator import ReconOrchestrator
from bountypilot.recon.subdomains import PassiveSubdomainDiscovery
from bountypilot.storage.repository import Repository

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/recon", tags=["Reconnaissance & Asset Discovery"])


class ReconStartRequest(BaseModel):
    """Parameters for running reconnaissance."""

    additional_subdomains: list[str] = Field(default_factory=list)
    ports_to_scan: list[int] | None = None


class SubdomainImportRequest(BaseModel):
    """Payload for importing user-supplied subdomains."""

    hostnames: list[str] = Field(..., min_length=1)


class AdapterStatusResponse(BaseModel):
    """Availability status of external security CLI tools."""

    name: str
    display_name: str
    available: bool
    version: str | None = None
    path: str | None = None
    supported_versions: str = ""
    is_optional: bool = True
    reason: str


class ToolRunRequest(BaseModel):
    """Execution parameters for invoking a specific security tool adapter."""

    ports: list[int] | None = None
    rate_limit: float = 15.0
    timeout: float = 60.0


class ToolRunResponse(BaseModel):
    """Execution summary of an external tool run."""

    tool: str
    status: str
    target: str
    exit_code: int | None
    duration_seconds: float
    items_count: int
    error_message: str | None = None


@router.get("/adapters/status", response_model=list[AdapterStatusResponse])
def get_adapters_status(
    _current_user: UserResponse = Depends(get_current_analyst),
) -> list[dict[str, Any]]:
    """
    Check availability and detected versions of external CLI adapters.
    Reports whether external binaries are present or native Python engines will be used.
    """
    statuses = ToolRegistry.get_statuses()
    return [
        {
            "name": s.name,
            "display_name": s.display_name,
            "available": s.available,
            "version": s.version,
            "path": s.path,
            "supported_versions": s.supported_versions,
            "is_optional": s.is_optional,
            "reason": s.reason,
        }
        for s in statuses
    ]


@router.post("/{engagement_id}/tools/{tool_name}/run", response_model=ToolRunResponse)
def run_tool_adapter(
    engagement_id: str,
    tool_name: str,
    payload: ToolRunRequest,
    repo: Repository = Depends(get_repository),
    _current_user: UserResponse = Depends(get_current_analyst),
    _rate_guard: None = Depends(rate_limit_guard),
) -> ToolRunResponse:
    """
    Execute a specific security tool adapter against an authorized engagement target.
    All executions are strictly gated by ScopeGuard and AdapterSecurityEnforcer.
    """
    try:
        engagement = repo.get_engagement(engagement_id)
    except RecordNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Engagement '{engagement_id}' not found.",
        ) from exc

    adapter = ToolRegistry.get_adapter(tool_name)
    if not adapter:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Unknown tool adapter '{tool_name}'. Available: nuclei, subfinder, dnsx, httpx, naabu, zap.",
        )

    t = engagement.target_definition
    from bountypilot.scope.guard import ScopeGuard

    scope_guard = ScopeGuard(
        target_url=t.normalized_url,
        allow_subdomains=t.allow_subdomains,
        allow_private_network=t.allow_private_network,
        allowed_ports=t.allowed_ports or [t.port],
        additional_hostnames=t.additional_hostnames,
    )

    # Mandatory security & scope enforcement
    AdapterSecurityEnforcer.validate_adapter_execution(
        engagement=engagement,
        target_input=t.normalized_url,
        scope_guard=scope_guard,
        ports=payload.ports,
    )

    # Execute tool with sanitized parameters
    target_arg = t.hostname if tool_name in ("subfinder", "dnsx", "naabu") else t.normalized_url
    res = adapter.run(
        target=target_arg,
        engagement_id=engagement_id,
        scope_guard=scope_guard,
        ports=payload.ports,
        rate_limit=payload.rate_limit,
        timeout=payload.timeout,
    )

    # Persist normalized records based on tool type
    items_count = 0
    if "findings" in res.metadata and res.metadata["findings"]:
        repo.save_findings(res.metadata["findings"])
        items_count = len(res.metadata["findings"])
    elif "assets" in res.metadata and res.metadata["assets"]:
        repo.save_discovered_assets(res.metadata["assets"])
        items_count = len(res.metadata["assets"])
    elif "records" in res.metadata and res.metadata["records"]:
        repo.save_dns_records(res.metadata["records"])
        items_count = len(res.metadata["records"])
    elif "ports" in res.metadata and res.metadata["ports"]:
        repo.save_port_services(res.metadata["ports"])
        items_count = len(res.metadata["ports"])
    elif "technologies" in res.metadata and res.metadata["technologies"]:
        repo.save_technology_fingerprints(res.metadata["technologies"])
        items_count = len(res.metadata["technologies"])

    return ToolRunResponse(
        tool=res.tool_name,
        status=res.status.value,
        target=res.target,
        exit_code=res.exit_code,
        duration_seconds=res.duration_seconds,
        items_count=items_count,
        error_message=res.error_message,
    )


@router.get("/{engagement_id}", response_model=ReconSummary)
def get_recon_summary(
    engagement_id: str,
    repo: Repository = Depends(get_repository),
    _current_user: UserResponse = Depends(get_current_analyst),
) -> ReconSummary:
    """
    Retrieve consolidated reconnaissance findings (DNS, TLS, assets, ports, tech) for an engagement.
    """
    try:
        repo.get_engagement(engagement_id)
    except RecordNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Engagement '{engagement_id}' not found.",
        ) from exc

    return repo.get_recon_summary(engagement_id)


@router.post("/{engagement_id}/start", response_model=ReconSummary)
def start_reconnaissance(
    engagement_id: str,
    payload: ReconStartRequest,
    repo: Repository = Depends(get_repository),
    _current_user: UserResponse = Depends(get_current_analyst),
    _rate_guard: None = Depends(rate_limit_guard),
) -> ReconSummary:
    """
    Execute full reconnaissance cycle (DNS, TLS, assets, ports, tech) for an authorized engagement.
    """
    try:
        engagement = repo.get_engagement(engagement_id)
    except RecordNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Engagement '{engagement_id}' not found.",
        ) from exc

    if not engagement.is_authorized:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Reconnaissance refused: Target engagement has not been explicitly authorized.",
        )

    try:
        orchestrator = ReconOrchestrator(
            engagement=engagement,
            repository=repo,
        )
        return orchestrator.run_recon(
            additional_subdomains=payload.additional_subdomains,
            ports_to_scan=payload.ports_to_scan,
        )
    except ScopeError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Scope violation during reconnaissance: {exc}",
        ) from exc
    except AuthorizationError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    except Exception as exc:
        logger.exception("Error executing reconnaissance: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Reconnaissance engine encountered an error: {exc}",
        ) from exc


@router.post("/{engagement_id}/subdomains/import")
def import_subdomains(
    engagement_id: str,
    payload: SubdomainImportRequest,
    repo: Repository = Depends(get_repository),
    _current_user: UserResponse = Depends(get_current_analyst),
) -> dict[str, Any]:
    """
    Import user-supplied hostnames and evaluate each against authorized target scope.
    """
    try:
        engagement = repo.get_engagement(engagement_id)
    except RecordNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Engagement '{engagement_id}' not found.",
        ) from exc

    sub_engine = PassiveSubdomainDiscovery()
    assets = sub_engine.import_user_hostnames(
        domain=engagement.target_definition.hostname,
        hostnames=payload.hostnames,
        engagement_id=engagement_id,
    )
    repo.save_discovered_assets(assets)

    return {
        "engagement_id": engagement_id,
        "imported_count": len(assets),
        "in_scope_count": sum(1 for a in assets if a.is_in_scope),
    }
