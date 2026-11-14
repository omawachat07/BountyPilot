"""Aggregated Operations Dashboard API."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from bountypilot.api.database import get_repository
from bountypilot.api.routes.scans import is_any_scan_running
from bountypilot.api.schemas.auth import UserResponse
from bountypilot.api.security import get_current_analyst, rate_limit_guard
from bountypilot.core.enums import Confidence, FindingStatus, Severity
from bountypilot.storage.repository import Repository

router = APIRouter(
    prefix="/dashboard", tags=["Operations Dashboard"], dependencies=[Depends(rate_limit_guard)]
)


class WorkspaceMetrics(BaseModel):
    registered_programs: int = 0
    authorized_targets: int = 0
    pending_scope_verification: int = 0
    discovered_assets: int = 0
    active_assessments: int = 0


class ReconMetrics(BaseModel):
    subdomains_discovered: int = 0
    dns_records: int = 0
    live_hosts: int = 0
    open_ports: int = 0
    technologies_detected: int = 0
    discovered_endpoints: int = 0


class VulnerabilityMetrics(BaseModel):
    assessments_running: int = 0
    assessments_completed: int = 0
    assessments_failed: int = 0
    total_findings: int = 0
    findings_by_severity: dict[str, int] = Field(default_factory=dict)
    findings_awaiting_verification: int = 0
    confirmed_findings: int = 0
    resolved_findings: int = 0
    unique_root_causes: int = 0
    primary_findings: int = 0


class DashboardOverviewResponse(BaseModel):
    workspace: WorkspaceMetrics
    reconnaissance: ReconMetrics
    vulnerability_assessment: VulnerabilityMetrics
    is_empty_workspace: bool
    recent_targets: list[dict[str, Any]] = Field(default_factory=list)
    recent_findings: list[dict[str, Any]] = Field(default_factory=list)
    recent_runs: list[dict[str, Any]] = Field(default_factory=list)


@router.get("/overview", response_model=DashboardOverviewResponse)
def get_dashboard_overview(
    analyst: UserResponse = Depends(get_current_analyst),
    repo: Repository = Depends(get_repository),
) -> DashboardOverviewResponse:
    """
    Compute live operational metrics across all programs, targets, and scan engines.
    Guarantees honest empty states without simulated numbers.
    """
    programs = repo.list_programs(owner_id=analyst.username)
    engagements = repo.list_engagements(owner_id=analyst.username, include_archived=False)

    authorized_count = sum(1 for e in engagements if e.is_authorized)
    pending_count = sum(1 for e in engagements if not e.is_authorized)

    # Active scanning state
    is_scanning = is_any_scan_running()
    active_assessments = 1 if is_scanning else 0

    # Query counts from SQLite for current user's engagements
    eng_ids = [e.engagement_id for e in engagements]
    db_conn = repo.db.conn
    cur = db_conn.cursor()

    subdomains_count = 0
    dns_count = 0
    ports_count = 0
    tech_count = 0
    endpoints_count = 0
    assessment_runs_count = 0
    failed_checks_count = 0

    if eng_ids:
        placeholders = ",".join("?" for _ in eng_ids)

        cur.execute(
            f"SELECT count(*) FROM discovered_assets WHERE engagement_id IN ({placeholders})",
            eng_ids,
        )
        subdomains_count = cur.fetchone()[0]

        cur.execute(
            f"SELECT count(*) FROM dns_records WHERE engagement_id IN ({placeholders})", eng_ids
        )
        dns_count = cur.fetchone()[0]

        cur.execute(
            f"SELECT count(*) FROM port_services WHERE engagement_id IN ({placeholders})", eng_ids
        )
        ports_count = cur.fetchone()[0]

        cur.execute(
            f"SELECT count(*) FROM technology_fingerprints WHERE engagement_id IN ({placeholders})",
            eng_ids,
        )
        tech_count = cur.fetchone()[0]

        cur.execute(
            f"SELECT count(*) FROM endpoints WHERE engagement_id IN ({placeholders})", eng_ids
        )
        endpoints_count = cur.fetchone()[0]

        cur.execute(
            f"SELECT count(*) FROM assessment_runs WHERE engagement_id IN ({placeholders})", eng_ids
        )
        assessment_runs_count = cur.fetchone()[0]

        cur.execute(
            f"""
            SELECT count(*) FROM check_executions ce
            JOIN assessment_runs ar ON ce.assessment_id = ar.assessment_id
            WHERE ar.engagement_id IN ({placeholders}) AND ce.status = 'failed'
            """,
            eng_ids,
        )
        failed_checks_count = cur.fetchone()[0]

    # Live hosts count is number of distinct hostnames with live endpoints or open ports
    live_hosts = (
        len({e.target_definition.hostname for e in engagements})
        if endpoints_count > 0 or ports_count > 0
        else 0
    )

    # Findings metrics
    all_findings = []
    if eng_ids:
        all_findings = repo.get_all_findings()
        # Filter to active (non-archived) engagements
        all_findings = [f for f in all_findings if f.engagement_id in set(eng_ids)]

    sev_counts = {
        "Critical": sum(1 for f in all_findings if f.severity == Severity.CRITICAL),
        "High": sum(1 for f in all_findings if f.severity == Severity.HIGH),
        "Medium": sum(1 for f in all_findings if f.severity == Severity.MEDIUM),
        "Low": sum(1 for f in all_findings if f.severity == Severity.LOW),
        "Informational": sum(1 for f in all_findings if f.severity == Severity.INFORMATIONAL),
    }

    awaiting_verification = sum(
        1 for f in all_findings if f.confidence == Confidence.MANUAL_VERIFICATION
    )
    confirmed_findings = sum(
        1
        for f in all_findings
        if f.confidence == Confidence.CONFIRMED or f.status == FindingStatus.OPEN
    )
    resolved_findings = sum(1 for f in all_findings if f.status == FindingStatus.RESOLVED)

    is_empty = len(programs) == 0 and len(engagements) == 0 and len(all_findings) == 0

    # Recent target snippets
    recent_targets = [
        {
            "engagement_id": e.engagement_id,
            "name": e.name,
            "hostname": e.target_definition.hostname,
            "normalized_url": e.target_definition.normalized_url,
            "environment": e.target_definition.environment,
            "is_authorized": e.is_authorized,
            "created_at": e.created_at.isoformat(),
        }
        for e in engagements[:5]
    ]

    # Recent findings snippets
    recent_findings = [
        {
            "finding_id": f.finding_id,
            "engagement_id": f.engagement_id,
            "title": f.title,
            "severity": f.severity.value,
            "status": f.status.value,
            "cwe_id": f.cwe_id,
            "first_observed": f.first_observed.isoformat(),
        }
        for f in all_findings[:6]
    ]

    # Recent runs
    recent_runs = []
    if eng_ids:
        cur.execute(
            f"""
            SELECT assessment_id, engagement_id, started_at, completed_at, total_endpoints, total_checks_executed
            FROM assessment_runs
            WHERE engagement_id IN ({placeholders})
            ORDER BY started_at DESC LIMIT 5
            """,
            eng_ids,
        )
        for r in cur.fetchall():
            recent_runs.append(
                {
                    "assessment_id": r["assessment_id"],
                    "engagement_id": r["engagement_id"],
                    "started_at": r["started_at"],
                    "completed_at": r["completed_at"],
                    "total_endpoints": r["total_endpoints"],
                    "total_checks_executed": r["total_checks_executed"],
                    "status": "completed",
                }
            )

    unique_root_causes_count = len({f.root_cause_id for f in all_findings if f.root_cause_id})
    primary_findings_count = sum(1 for f in all_findings if f.is_primary)

    return DashboardOverviewResponse(
        workspace=WorkspaceMetrics(
            registered_programs=len(programs),
            authorized_targets=authorized_count,
            pending_scope_verification=pending_count,
            discovered_assets=subdomains_count,
            active_assessments=active_assessments,
        ),
        reconnaissance=ReconMetrics(
            subdomains_discovered=subdomains_count,
            dns_records=dns_count,
            live_hosts=live_hosts,
            open_ports=ports_count,
            technologies_detected=tech_count,
            discovered_endpoints=endpoints_count,
        ),
        vulnerability_assessment=VulnerabilityMetrics(
            assessments_running=active_assessments,
            assessments_completed=assessment_runs_count,
            assessments_failed=failed_checks_count,
            total_findings=len(all_findings),
            findings_by_severity=sev_counts,
            findings_awaiting_verification=awaiting_verification,
            confirmed_findings=confirmed_findings,
            resolved_findings=resolved_findings,
            unique_root_causes=unique_root_causes_count,
            primary_findings=primary_findings_count,
        ),
        is_empty_workspace=is_empty,
        recent_targets=recent_targets,
        recent_findings=recent_findings,
        recent_runs=recent_runs,
    )
