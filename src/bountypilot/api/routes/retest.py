"""Fix-and-retest verification route."""

from fastapi import APIRouter, Depends, HTTPException, status

from bountypilot.api.database import get_repository
from bountypilot.api.schemas.auth import UserResponse
from bountypilot.api.schemas.retest import RetestRequest, RetestResponse
from bountypilot.api.security import get_current_analyst, rate_limit_guard
from bountypilot.core.exceptions import RecordNotFoundError
from bountypilot.findings.retest import RetestEngine
from bountypilot.storage.repository import Repository

router = APIRouter(prefix="/retest", tags=["Fix & Retest"])


@router.post("/{finding_id}", response_model=RetestResponse)
def retest_finding(
    finding_id: str,
    payload: RetestRequest,
    analyst: UserResponse = Depends(get_current_analyst),
    _rate_limit: None = Depends(rate_limit_guard),
    repo: Repository = Depends(get_repository),
) -> RetestResponse:
    """Execute automated defensive retest against the finding endpoint to verify remediation."""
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

    try:
        engine = RetestEngine(repo)
        result = engine.retest_finding(finding_id=finding_id, analyst_note=payload.analyst_note)
        return RetestResponse(
            finding_id=result.finding_id,
            previous_status=result.previous_status.value
            if hasattr(result.previous_status, "value")
            else str(result.previous_status),
            new_status=result.new_status.value
            if hasattr(result.new_status, "value")
            else str(result.new_status),
            outcome=result.outcome,
            timestamp=result.timestamp,
            endpoint_url=result.endpoint_url,
            previous_evidence=result.previous_evidence,
            new_evidence=result.new_evidence,
            details=result.details,
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Retest execution failed: {exc}",
        ) from exc
