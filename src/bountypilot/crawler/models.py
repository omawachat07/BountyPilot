"""Models for discovered endpoints and crawler statistics."""

import uuid
from datetime import UTC, datetime

from pydantic import BaseModel, Field


def utc_now() -> datetime:
    """Return current UTC timestamp."""
    return datetime.now(UTC)


class EndpointRecord(BaseModel):
    """An inventory record of an in-scope HTTP endpoint."""

    endpoint_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    url: str
    method: str = "GET"
    status_code: int
    content_type: str = ""
    byte_size: int = 0
    response_time_ms: float = 0.0
    headers: dict[str, str] = Field(default_factory=dict)
    depth: int = 0
    parent_url: str | None = None
    discovered_links: list[str] = Field(default_factory=list)
    discovered_at: datetime = Field(default_factory=utc_now)


class CrawlSummary(BaseModel):
    """Execution metrics from a bounded crawl run."""

    total_visited: int = 0
    total_discovered_links: int = 0
    out_of_scope_rejected: int = 0
    skipped_binaries: int = 0
    request_failures: int = 0
    max_depth_reached: int = 0
    limit_reached: bool = False
    duration_seconds: float = 0.0
