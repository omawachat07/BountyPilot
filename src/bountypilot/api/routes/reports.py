"""Security assessment report generation routes (PDF, HTML, JSON, Markdown)."""

from fastapi import APIRouter, Depends, HTTPException, Response, status
from fastapi.responses import HTMLResponse, PlainTextResponse

from bountypilot.api.database import get_repository
from bountypilot.api.schemas.auth import UserResponse
from bountypilot.api.security import get_current_analyst, rate_limit_guard
from bountypilot.core.exceptions import RecordNotFoundError
from bountypilot.reporting.html_reporter import generate_html_report
from bountypilot.reporting.json_reporter import generate_json_report
from bountypilot.reporting.markdown_reporter import generate_markdown_report
from bountypilot.reporting.models import ReportData
from bountypilot.reporting.pdf_reporter import generate_pdf_report
from bountypilot.storage.repository import Repository

router = APIRouter(prefix="/reports", tags=["Reports"], dependencies=[Depends(rate_limit_guard)])


def _build_report_data(engagement_id: str, repo: Repository, owner_id: str) -> ReportData:
    try:
        eng = repo.get_engagement(engagement_id, owner_id=owner_id)
    except RecordNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Engagement '{engagement_id}' not found.",
        ) from None
    endpoints = repo.get_endpoints(engagement_id)
    checks = repo.get_latest_checks(engagement_id)
    findings = repo.get_findings(engagement_id)

    return ReportData(
        engagement=eng,
        endpoints=endpoints,
        checks=checks,
        findings=findings,
    )


@router.get("/{engagement_id}/pdf")
def export_pdf_report(
    engagement_id: str,
    analyst: UserResponse = Depends(get_current_analyst),
    repo: Repository = Depends(get_repository),
) -> Response:
    """Generate executive and technical AppSec PDF report."""
    report_data = _build_report_data(engagement_id, repo, owner_id=analyst.username)
    try:
        pdf_bytes = generate_pdf_report(report_data)
        filename = f"bountypilot_report_{engagement_id}.pdf"
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Cache-Control": "no-store, no-cache, must-revalidate, private",
            },
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to generate PDF report.",
        ) from exc


@router.get("/{engagement_id}/html", response_class=HTMLResponse)
def export_html_report(
    engagement_id: str,
    analyst: UserResponse = Depends(get_current_analyst),
    repo: Repository = Depends(get_repository),
) -> Response:
    """Generate sanitized HTML security assessment report."""
    report_data = _build_report_data(engagement_id, repo, owner_id=analyst.username)
    html_content = generate_html_report(report_data)
    return HTMLResponse(
        content=html_content,
        headers={"Cache-Control": "no-store, no-cache, must-revalidate, private"},
    )


@router.get("/{engagement_id}/json")
def export_json_report(
    engagement_id: str,
    analyst: UserResponse = Depends(get_current_analyst),
    repo: Repository = Depends(get_repository),
) -> Response:
    """Export machine-readable JSON security findings and evidence."""
    report_data = _build_report_data(engagement_id, repo, owner_id=analyst.username)
    json_str = generate_json_report(report_data)
    filename = f"bountypilot_report_{engagement_id}.json"
    return Response(
        content=json_str,
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store, no-cache, must-revalidate, private",
        },
    )


@router.get("/{engagement_id}/markdown", response_class=PlainTextResponse)
def export_markdown_report(
    engagement_id: str,
    analyst: UserResponse = Depends(get_current_analyst),
    repo: Repository = Depends(get_repository),
) -> Response:
    """Export developer and bug-bounty ready Markdown report."""
    report_data = _build_report_data(engagement_id, repo, owner_id=analyst.username)
    md_content = generate_markdown_report(report_data)
    return PlainTextResponse(
        content=md_content,
        headers={"Cache-Control": "no-store, no-cache, must-revalidate, private"},
    )
