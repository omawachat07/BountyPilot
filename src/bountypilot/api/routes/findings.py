"""Vulnerability catalog and finding management routes."""

from fastapi import APIRouter, Depends, HTTPException, Query, status

from bountypilot.api.database import get_repository
from bountypilot.api.schemas.auth import UserResponse
from bountypilot.api.schemas.findings import (
    EvidenceItemResponse,
    FindingResponse,
    FindingStatusUpdateRequest,
)
from bountypilot.api.security import get_current_analyst, rate_limit_guard
from bountypilot.core.enums import FindingStatus
from bountypilot.core.exceptions import RecordNotFoundError
from bountypilot.findings.models import Finding
from bountypilot.storage.repository import Repository

router = APIRouter(prefix="/findings", tags=["Findings"])


def _to_finding_response(f: Finding) -> FindingResponse:
    ev_items = [
        EvidenceItemResponse(
            evidence_id=e.evidence_id,
            url=e.url,
            snippet=e.snippet,
            recorded_at=e.recorded_at,
            response_status=e.response_status,
            method=e.method,
            headers_snippet=e.headers_snippet,
        )
        for e in f.evidence_items
    ]
    return FindingResponse(
        finding_id=f.finding_id,
        engagement_id=f.engagement_id,
        rule_id=f.rule_id,
        title=f.title,
        description=f.description,
        category=f.category,
        severity=f.severity.value if hasattr(f.severity, "value") else str(f.severity),
        confidence=f.confidence.value if hasattr(f.confidence, "value") else str(f.confidence),
        affected_urls=f.affected_urls,
        evidence_items=ev_items,
        detection_method=f.detection_method,
        reproduction_steps=f.reproduction_steps,
        impact=f.impact,
        remediation=f.remediation,
        cwe_id=f.cwe_id,
        heuristic_score=f.heuristic_score,
        status=f.status.value if hasattr(f.status, "value") else str(f.status),
        first_observed=f.first_observed,
        last_observed=f.last_observed,
        manual_review_notes=f.manual_review_notes,
        status_notes=f.status_notes,
        owasp_category=f.owasp_category,
        wstg_id=f.wstg_id,
        root_cause_id=f.root_cause_id,
        root_cause_title=f.root_cause_title,
        is_primary=f.is_primary,
        correlated_finding_ids=f.correlated_finding_ids,
        environmental_context=f.environmental_context,
    )


@router.get("", response_model=list[FindingResponse])
def list_findings(
    engagement_id: str | None = Query(default=None, description="Filter by engagement ID"),
    severity: str | None = Query(default=None, description="Filter by severity"),
    status_filter: str | None = Query(default=None, alias="status", description="Filter by status"),
    search: str | None = Query(default=None, description="Search in title or description"),
    analyst: UserResponse = Depends(get_current_analyst),
    _rate_limit: None = Depends(rate_limit_guard),
    repo: Repository = Depends(get_repository),
) -> list[FindingResponse]:
    """Retrieve list of consolidated findings across authorized engagements."""
    if engagement_id:
        try:
            repo.get_engagement(engagement_id, owner_id=analyst.username)
        except RecordNotFoundError:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Engagement '{engagement_id}' not found.",
            ) from None
        findings = repo.get_findings(engagement_id)
    else:
        engagements = repo.list_engagements(owner_id=analyst.username)
        eng_ids = {e.engagement_id for e in engagements}
        findings = [f for f in repo.get_all_findings() if f.engagement_id in eng_ids]

    if severity:
        sev_upper = severity.upper()
        findings = [
            f
            for f in findings
            if (f.severity.value if hasattr(f.severity, "value") else str(f.severity)).upper()
            == sev_upper
        ]

    if status_filter:
        st_upper = status_filter.upper()
        findings = [
            f
            for f in findings
            if (f.status.value if hasattr(f.status, "value") else str(f.status)).upper() == st_upper
        ]

    if search:
        search_lower = search.lower()
        findings = [
            f
            for f in findings
            if search_lower in f.title.lower() or search_lower in f.description.lower()
        ]

    return [_to_finding_response(f) for f in findings]


@router.get("/{finding_id}", response_model=FindingResponse)
def get_finding_detail(
    finding_id: str,
    analyst: UserResponse = Depends(get_current_analyst),
    _rate_limit: None = Depends(rate_limit_guard),
    repo: Repository = Depends(get_repository),
) -> FindingResponse:
    """Retrieve detailed record and evidence for a specific finding."""
    finding = repo.get_finding(finding_id)
    if not finding:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Finding '{finding_id}' not found.",
        )
    try:
        repo.get_engagement(finding.engagement_id, owner_id=analyst.username)
    except RecordNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Finding '{finding_id}' not found.",
        ) from None
    return _to_finding_response(finding)


@router.patch("/{finding_id}/status", response_model=FindingResponse)
def update_finding_status(
    finding_id: str,
    payload: FindingStatusUpdateRequest,
    analyst: UserResponse = Depends(get_current_analyst),
    _rate_limit: None = Depends(rate_limit_guard),
    repo: Repository = Depends(get_repository),
) -> FindingResponse:
    """Update finding triage status (e.g. OPEN, RESOLVED, FALSE_POSITIVE, ACCEPTED_RISK)."""
    finding = repo.get_finding(finding_id)
    if not finding:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Finding '{finding_id}' not found.",
        )
    try:
        repo.get_engagement(finding.engagement_id, owner_id=analyst.username)
    except RecordNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Finding '{finding_id}' not found.",
        ) from None

    normalized_input = payload.status.strip().lower().replace("-", "_").replace(" ", "_")
    status_lookup: dict[str, FindingStatus] = {
        "open": FindingStatus.OPEN,
        "resolved": FindingStatus.RESOLVED,
        "false_positive": FindingStatus.FALSE_POSITIVE,
        "accepted_risk": FindingStatus.ACCEPTED_RISK,
    }

    if normalized_input not in status_lookup:
        # Also check direct enum value match
        matched = None
        for fs in FindingStatus:
            if fs.value.lower() == payload.status.strip().lower():
                matched = fs
                break
        if not matched:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Invalid finding status '{payload.status}'. Allowed: {[s.value for s in FindingStatus]}",
            )
        new_status = matched
    else:
        new_status = status_lookup[normalized_input]

    try:
        repo.update_finding_status(finding_id, new_status, notes=payload.notes)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Failed to update finding '{finding_id}': {exc}",
        ) from exc

    updated = repo.get_finding(finding_id)
    if not updated:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Finding '{finding_id}' not found after update.",
        )
    return _to_finding_response(updated)
