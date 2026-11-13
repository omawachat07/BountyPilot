"""Route explorer and endpoint inventory schemas."""

from datetime import datetime

from pydantic import BaseModel, Field


class EndpointResponse(BaseModel):
    """Discovered in-scope endpoint record."""

    endpoint_id: str
    engagement_id: str
    url: str
    method: str
    status_code: int
    content_type: str
    byte_size: int
    response_time_ms: float
    depth: int
    parent_url: str | None = None
    discovered_at: datetime
    discovered_links: list[str] = Field(default_factory=list)


class OpenApiImportRequest(BaseModel):
    """Import endpoints from OpenAPI specification JSON / YAML."""

    engagement_id: str = Field(..., description="Target engagement ID")
    spec_content: str = Field(..., description="OpenAPI 3.x or Swagger 2.0 JSON or YAML content")
