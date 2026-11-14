"""Vulnerability and finding schemas."""

from datetime import datetime

from pydantic import BaseModel, Field


class EvidenceItemResponse(BaseModel):
    """Specific evidence item associated with a finding."""

    evidence_id: str
    url: str
    snippet: str
    recorded_at: datetime
    response_status: int | None = None
    method: str = "GET"
    headers_snippet: str | None = None


class FindingResponse(BaseModel):
    """Consolidated security finding."""

    finding_id: str
    engagement_id: str
    rule_id: str
    title: str
    description: str
    category: str
    severity: str
    confidence: str
    affected_urls: list[str]
    evidence_items: list[EvidenceItemResponse]
    detection_method: str
    reproduction_steps: str
    impact: str
    remediation: str
    cwe_id: str | None = None
    heuristic_score: float = 0.0
    status: str
    first_observed: datetime
    last_observed: datetime
    manual_review_notes: str | None = None
    status_notes: str | None = None
    owasp_category: str | None = None
    wstg_id: str | None = None
    root_cause_id: str | None = None
    root_cause_title: str | None = None
    is_primary: bool = True
    correlated_finding_ids: list[str] = Field(default_factory=list)
    environmental_context: str | None = None


class FindingStatusUpdateRequest(BaseModel):
    """Update triage or resolution status for a finding."""

    status: str = Field(..., description="OPEN, TRIAGED, FALSE_POSITIVE, ACCEPTED_RISK, RESOLVED")
    notes: str = Field(default="", description="Analyst rationale or remediation verification note")
