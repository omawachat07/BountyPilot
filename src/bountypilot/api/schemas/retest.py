"""Fix-and-retest verification schemas."""

from datetime import datetime

from pydantic import BaseModel, Field


class RetestRequest(BaseModel):
    """Payload to trigger retesting of a specific finding."""

    analyst_note: str = Field(default="", description="Optional note describing the deployed fix")


class RetestResponse(BaseModel):
    """Result of automated retest verification."""

    finding_id: str
    previous_status: str
    new_status: str
    outcome: str  # RESOLVED, PERSISTS, CANNOT_VERIFY
    timestamp: datetime
    endpoint_url: str
    previous_evidence: list[str]
    new_evidence: str
    details: dict[str, object]
