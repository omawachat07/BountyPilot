"""Route explorer and endpoint inventory endpoints."""

import json
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urljoin

from fastapi import APIRouter, Depends, HTTPException, Query, status

from bountypilot.api.database import get_repository
from bountypilot.api.schemas.auth import UserResponse
from bountypilot.api.schemas.routes import EndpointResponse, OpenApiImportRequest
from bountypilot.api.security import get_current_analyst, rate_limit_guard
from bountypilot.core.exceptions import RecordNotFoundError
from bountypilot.crawler.models import EndpointRecord
from bountypilot.storage.repository import Repository

router = APIRouter(prefix="/routes", tags=["Route Explorer"])


@router.get("", response_model=list[EndpointResponse])
def get_routes(
    engagement_id: str = Query(..., description="Target engagement ID"),
    search: str | None = Query(default=None, description="Search path or URL"),
    method: str | None = Query(default=None, description="Filter by HTTP method"),
    analyst: UserResponse = Depends(get_current_analyst),
    _rate_limit: None = Depends(rate_limit_guard),
    repo: Repository = Depends(get_repository),
) -> list[EndpointResponse]:
    """Retrieve all discovered endpoints for a given authorized engagement."""
    try:
        repo.get_engagement(engagement_id, owner_id=analyst.username)
    except RecordNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Target engagement '{engagement_id}' not found.",
        ) from None

    endpoints = repo.get_endpoints(engagement_id)
    if search:
        search_lower = search.lower()
        endpoints = [ep for ep in endpoints if search_lower in ep.url.lower()]
    if method:
        method_upper = method.upper()
        endpoints = [ep for ep in endpoints if ep.method.upper() == method_upper]

    return [
        EndpointResponse(
            endpoint_id=ep.endpoint_id,
            engagement_id=engagement_id,
            url=ep.url,
            method=ep.method,
            status_code=ep.status_code,
            content_type=ep.content_type or "",
            byte_size=ep.byte_size,
            response_time_ms=ep.response_time_ms,
            depth=ep.depth,
            parent_url=ep.parent_url,
            discovered_at=ep.discovered_at,
            discovered_links=ep.discovered_links or [],
        )
        for ep in endpoints
    ]


@router.post("/import-openapi", response_model=dict[str, Any])
def import_openapi(
    payload: OpenApiImportRequest,
    analyst: UserResponse = Depends(get_current_analyst),
    _rate_limit: None = Depends(rate_limit_guard),
    repo: Repository = Depends(get_repository),
) -> dict[str, Any]:
    """Import and parse routes from an OpenAPI or Swagger JSON document into authorized scope."""
    try:
        eng = repo.get_engagement(payload.engagement_id, owner_id=analyst.username)
    except RecordNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Engagement '{payload.engagement_id}' not found.",
        ) from None

    try:
        spec_data = json.loads(payload.spec_content)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid JSON specification: {exc}",
        ) from exc

    paths = spec_data.get("paths", {})
    if not paths or not isinstance(paths, dict):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Specification must contain a valid 'paths' object.",
        )

    base_url = eng.target_definition.normalized_url.rstrip("/")
    imported_endpoints: list[EndpointRecord] = []

    for path_str, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        for http_method in ("get", "head", "options"):
            if http_method in path_item:
                full_url = urljoin(base_url + "/", path_str.lstrip("/"))
                ep = EndpointRecord(
                    url=full_url,
                    method=http_method.upper(),
                    status_code=200,
                    content_type="application/json",
                    byte_size=0,
                    depth=1,
                    parent_url=base_url,
                    discovered_at=datetime.now(UTC),
                )
                imported_endpoints.append(ep)

    if imported_endpoints:
        repo.save_endpoints(payload.engagement_id, imported_endpoints)

    return {
        "success": True,
        "imported_count": len(imported_endpoints),
        "message": f"Successfully imported {len(imported_endpoints)} routes from OpenAPI spec.",
    }
