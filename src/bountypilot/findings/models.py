"""Domain models for consolidated findings, evidence provenance, and status tracking."""

import uuid
from datetime import UTC, datetime

from pydantic import BaseModel, Field

from bountypilot.core.enums import Confidence, FindingStatus, Severity


def utc_now() -> datetime:
    """Return current UTC timestamp."""
    return datetime.now(UTC)


class EvidenceItem(BaseModel):
    """Sanitized evidence observation tied to a specific endpoint and rule."""

    evidence_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    url: str
    snippet: str
    recorded_at: datetime = Field(default_factory=utc_now)
    response_status: int | None = None
    method: str = "GET"
    headers_snippet: str | None = None


class Finding(BaseModel):
    """Consolidated, deduplicated security finding with evidence provenance."""

    finding_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    engagement_id: str
    rule_id: str
    title: str
    description: str
    category: str
    severity: Severity
    confidence: Confidence
    affected_urls: list[str] = Field(default_factory=list)
    evidence_items: list[EvidenceItem] = Field(default_factory=list)
    detection_method: str
    reproduction_steps: str
    impact: str
    remediation: str
    cwe_id: str | None = None
    heuristic_score: float = 0.0
    status: FindingStatus = FindingStatus.OPEN
    first_observed: datetime = Field(default_factory=utc_now)
    last_observed: datetime = Field(default_factory=utc_now)
    owasp_category: str | None = None
    wstg_id: str | None = None
    manual_review_notes: str | None = None
    status_notes: str | None = None
    root_cause_id: str | None = None
    root_cause_title: str | None = None
    is_primary: bool = True
    correlated_finding_ids: list[str] = Field(default_factory=list)
    environmental_context: str | None = None

    def update_status(self, new_status: FindingStatus, notes: str | None = None) -> None:
        """Update finding lifecycle status with required audit note."""
        self.status = new_status
        if notes:
            self.status_notes = notes
        self.last_observed = utc_now()
