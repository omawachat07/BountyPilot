"""Burp Suite and External Tool Interoperability API routes."""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel, Field

from bountypilot.api.database import get_repository
from bountypilot.api.schemas.auth import UserResponse
from bountypilot.api.security import get_current_analyst, rate_limit_guard
from bountypilot.core.exceptions import RecordNotFoundError
from bountypilot.crawler.models import EndpointRecord
from bountypilot.interop.burp import (
    export_findings_to_burp_xml,
    export_findings_to_json,
    parse_burp_items_xml,
    parse_burp_xml_issues,
)
from bountypilot.storage.repository import Repository

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/interop",
    tags=["Interoperability & External Integrations"],
    dependencies=[Depends(rate_limit_guard)],
)


class BurpImportIssuesRequest(BaseModel):
    engagement_id: str = Field(..., description="Target engagement ID")
    xml_content: str = Field(..., description="Burp Scanner XML issue export content")


class BurpImportTrafficRequest(BaseModel):
    engagement_id: str = Field(..., description="Target engagement ID")
    xml_content: str = Field(..., description="Burp Proxy history XML items content")


class BurpImportResultResponse(BaseModel):
    status: str
    imported_count: int
    items: list[str] = Field(default_factory=list)


@router.post("/burp/import-issues", response_model=BurpImportResultResponse)
def import_burp_issues(
    payload: BurpImportIssuesRequest,
    analyst: UserResponse = Depends(get_current_analyst),
    repo: Repository = Depends(get_repository),
) -> BurpImportResultResponse:
    """Import Burp Scanner XML issues into BountyPilot findings."""
    try:
        repo.get_engagement(payload.engagement_id, owner_id=analyst.username)
    except RecordNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Engagement '{payload.engagement_id}' not found.",
        ) from None

    try:
        findings = parse_burp_xml_issues(payload.xml_content, payload.engagement_id)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Failed to parse Burp XML: {exc}",
        ) from exc

    if findings:
        repo.save_findings(findings)
    saved_ids = [f.finding_id for f in findings]

    return BurpImportResultResponse(
        status="success",
        imported_count=len(saved_ids),
        items=saved_ids,
    )


@router.post("/burp/import-traffic", response_model=BurpImportResultResponse)
def import_burp_traffic(
    payload: BurpImportTrafficRequest,
    analyst: UserResponse = Depends(get_current_analyst),
    repo: Repository = Depends(get_repository),
) -> BurpImportResultResponse:
    """Import Burp Proxy items XML into BountyPilot endpoint inventory."""
    try:
        repo.get_engagement(payload.engagement_id, owner_id=analyst.username)
    except RecordNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Engagement '{payload.engagement_id}' not found.",
        ) from None

    try:
        raw_endpoints = parse_burp_items_xml(payload.xml_content)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Failed to parse Burp items XML: {exc}",
        ) from exc

    endpoint_records: list[EndpointRecord] = []
    for ep in raw_endpoints:
        record = EndpointRecord(
            url=ep["url"],
            method=ep.get("method") or "GET",
            status_code=ep.get("status_code") or 200,
        )
        endpoint_records.append(record)

    if endpoint_records:
        repo.save_endpoints(payload.engagement_id, endpoint_records)

    return BurpImportResultResponse(
        status="success",
        imported_count=len(endpoint_records),
        items=[ep.url for ep in endpoint_records],
    )


@router.get("/burp/export-xml/{engagement_id}")
def export_burp_xml(
    engagement_id: str,
    analyst: UserResponse = Depends(get_current_analyst),
    repo: Repository = Depends(get_repository),
) -> Response:
    """Export engagement findings to Burp-compatible XML."""
    try:
        repo.get_engagement(engagement_id, owner_id=analyst.username)
    except RecordNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Engagement '{engagement_id}' not found.",
        ) from None

    findings = repo.get_findings(engagement_id)
    xml_content = export_findings_to_burp_xml(findings)
    filename = f"bountypilot_burp_export_{engagement_id}.xml"

    return Response(
        content=xml_content,
        media_type="application/xml",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store, no-cache, must-revalidate, private",
        },
    )


@router.get("/burp/export-json/{engagement_id}")
def export_findings_json_route(
    engagement_id: str,
    analyst: UserResponse = Depends(get_current_analyst),
    repo: Repository = Depends(get_repository),
) -> list[dict[str, Any]]:
    """Export engagement findings to standardized JSON defect format."""
    try:
        repo.get_engagement(engagement_id, owner_id=analyst.username)
    except RecordNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Engagement '{engagement_id}' not found.",
        ) from None

    findings = repo.get_findings(engagement_id)
    return export_findings_to_json(findings)
