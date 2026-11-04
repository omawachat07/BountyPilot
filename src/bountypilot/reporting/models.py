"""Reporting data structures and metadata containers."""

from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field

from bountypilot.analyzers.orchestrator import CheckExecution
from bountypilot.crawler.models import EndpointRecord
from bountypilot.engagements.models import Engagement
from bountypilot.findings.models import Finding


def utc_now() -> datetime:
    """Return current UTC timestamp."""
    return datetime.now(UTC)


class ReportData(BaseModel):
    """Aggregate data structure used to generate JSON, Markdown, and HTML reports."""

    engagement: Engagement
    generated_at: datetime = Field(default_factory=utc_now)
    endpoints: list[EndpointRecord] = Field(default_factory=list)
    checks: list[CheckExecution] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    scan_limits: dict[str, Any] = Field(default_factory=dict)
    limitations: list[str] = Field(
        default_factory=lambda: [
            "BountyPilot is a bounded, non-destructive security assessment tool; it does not perform automated exploitation.",
            "Testing is performed without application-layer authentication in this version; personalized views are not assessed.",
            "State-changing methods (POST, PUT, DELETE, PATCH, TRACE) and form submissions are strictly prohibited by safety policy.",
            "Findings reflect passive observations and safe active configuration probes conducted within the authorized scope.",
        ]
    )
