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
    DnsxAdapter,
    HttpxCliAdapter,
    NaabuAdapter,
    NucleiAdapter,
    SubfinderAdapter,
    ZapAdapter,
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
    available: bool
    path: str | None = None
    reason: str


@router.get("/adapters/status", response_model=list[AdapterStatusResponse])
def get_adapters_status(
    _current_user: UserResponse = Depends(get_current_analyst),
) -> list[dict[str, Any]]:
    """
    Check availability of external CLI adapters (subfinder, dnsx, httpx, naabu, nuclei).
    Reports whether external binaries are present or native Python engines will be used.
    """
    adapters = [
        SubfinderAdapter(),
        DnsxAdapter(),
        HttpxCliAdapter(),
        NaabuAdapter(),
        NucleiAdapter(),
        ZapAdapter(),
    ]
    return [
        {
            "name": a.binary_name,
            "available": a.check_availability().available,
            "path": a.check_availability().path,
            "reason": a.check_availability().reason,
        }
        for a in adapters
    ]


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
