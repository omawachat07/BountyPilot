"""Scan and assessment execution schemas."""

from datetime import datetime

from pydantic import BaseModel, Field


class ScanStartRequest(BaseModel):
    """Scan execution configuration parameters."""

    engagement_id: str = Field(..., description="Target engagement ID")
    max_depth: int = Field(default=2, ge=0, le=5, description="Maximum crawl depth")
    max_pages: int = Field(default=50, ge=1, le=200, description="Max endpoints to discover")
    rate_limit_rps: float = Field(default=1.0, ge=0.2, le=5.0, description="Requests per second")
    confirmed_authorized: bool = Field(
        ..., description="Analyst explicitly confirms authorization for this scan"
    )


class ScanRunResponse(BaseModel):
    """Scan execution record."""

    assessment_id: str
    engagement_id: str
    started_at: datetime
    completed_at: datetime
    total_endpoints: int
    total_checks_executed: int
    status: str = "COMPLETED"


class LiveScanStatus(BaseModel):
    """Real-time scan progress telemetry."""

    is_running: bool
    engagement_id: str | None = None
    stage: str = "IDLE"  # IDLE, INITIALIZING, CRAWLING, ANALYZING, CORRELATING, FINISHED, ERROR
    progress_percent: int = 0
    endpoints_discovered: int = 0
    checks_completed: int = 0
    findings_count: int = 0
    current_url: str | None = None
    error_message: str | None = None
