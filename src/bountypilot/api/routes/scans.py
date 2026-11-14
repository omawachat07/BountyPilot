"""Scan and assessment execution routes with live telemetry."""

import threading

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, status

from bountypilot.analyzers.orchestrator import AnalysisOrchestrator
from bountypilot.api.database import get_database, get_repository
from bountypilot.api.schemas.auth import UserResponse
from bountypilot.api.schemas.scans import LiveScanStatus, ScanRunResponse, ScanStartRequest
from bountypilot.api.security import get_current_analyst, rate_limit_guard
from bountypilot.core.config import CrawlerLimits, NetworkLimits
from bountypilot.core.enums import AssessmentStatus, AuditEventType
from bountypilot.core.exceptions import RecordNotFoundError
from bountypilot.core.models import AuditEvent
from bountypilot.crawler.crawler import BoundedCrawler
from bountypilot.findings.correlator import FindingCorrelator
from bountypilot.network.client import GuardedHttpClient
from bountypilot.recon.adapters import NucleiAdapter
from bountypilot.scope.guard import ScopeGuard
from bountypilot.storage.repository import Repository

router = APIRouter(prefix="/scans", tags=["Assessments & Scans"])

# Global state for active scan tracking
_scan_lock = threading.Lock()
_active_scan: LiveScanStatus = LiveScanStatus(is_running=False)
_cancel_requested = threading.Event()


def is_any_scan_running() -> bool:
    """Return whether a scan is currently running."""
    with _scan_lock:
        return _active_scan.is_running


def _run_scan_worker(
    engagement_id: str,
    max_depth: int,
    max_pages: int,
    rate_limit_rps: float,
) -> None:
    """Worker executing crawl and analyzer assessment in background."""
    global _active_scan
    db = get_database()
    repo = Repository(db)

    try:
        eng = repo.get_engagement(engagement_id)
        if not eng:
            _active_scan = LiveScanStatus(
                is_running=False,
                stage="ERROR",
                error_message=f"Engagement '{engagement_id}' not found.",
            )
            return

        t = eng.target_definition
        guard = ScopeGuard(
            target_url=t.normalized_url,
            allow_subdomains=t.allow_subdomains,
            allow_private_network=t.allow_private_network,
            allowed_ports=t.allowed_ports,
            additional_hostnames=t.additional_hostnames,
        )
        net_limits = NetworkLimits(requests_per_second=rate_limit_rps)
        crawler_limits = CrawlerLimits(max_depth=max_depth, max_pages=max_pages)

        with _scan_lock:
            _active_scan = LiveScanStatus(
                is_running=True,
                engagement_id=engagement_id,
                stage="INITIALIZING",
                progress_percent=10,
                current_url=t.normalized_url,
            )

        with GuardedHttpClient(scope_guard=guard, limits=net_limits) as client:
            if _cancel_requested.is_set():
                return

            with _scan_lock:
                _active_scan.stage = "CRAWLING"
                _active_scan.progress_percent = 25

            crawler = BoundedCrawler(client=client, scope_guard=guard, limits=crawler_limits)
            inventory, responses, summary = crawler.crawl(t.normalized_url)
            repo.save_endpoints(engagement_id, inventory)

            with _scan_lock:
                _active_scan.endpoints_discovered = len(inventory)
                _active_scan.stage = "ANALYZING"
                _active_scan.progress_percent = 60

            if _cancel_requested.is_set():
                return

            orchestrator = AnalysisOrchestrator.create_default(client=client)
            result = orchestrator.run_assessment(
                engagement_id=engagement_id,
                endpoints=inventory,
                responses=responses,
            )
            repo.save_assessment_run(result)

            with _scan_lock:
                _active_scan.checks_completed = len(result.checks)
                _active_scan.stage = "CORRELATING"
                _active_scan.progress_percent = 85

            status_map = {ep.url: ep.status_code for ep in inventory}
            findings = FindingCorrelator.correlate(
                engagement_id=engagement_id,
                raw_findings=result.raw_findings,
                environment=t.environment,
                target_hostname=t.hostname,
                endpoint_status_map=status_map,
            )

            # Optional Nuclei vulnerability scan augmentation if available
            nuclei_adapter = NucleiAdapter()
            if nuclei_adapter.is_available:
                try:
                    nuclei_res = nuclei_adapter.run(
                        target=t.normalized_url,
                        engagement_id=engagement_id,
                        cancel_event=_cancel_requested,
                    )
                    nuclei_findings = nuclei_res.metadata.get("findings", [])
                    if nuclei_findings:
                        findings.extend(nuclei_findings)
                except Exception:
                    pass

            repo.save_findings(findings)

            eng.status = AssessmentStatus.COMPLETED
            repo.save_engagement(eng)

            repo.save_audit_event(
                AuditEvent(
                    engagement_id=engagement_id,
                    event_type=AuditEventType.ASSESSMENT_COMPLETED,
                    description=f"Assessment completed with {len(findings)} findings.",
                    details={"endpoints": len(inventory), "findings": len(findings)},
                )
            )

            with _scan_lock:
                _active_scan = LiveScanStatus(
                    is_running=False,
                    engagement_id=engagement_id,
                    stage="FINISHED",
                    progress_percent=100,
                    endpoints_discovered=len(inventory),
                    checks_completed=len(result.checks),
                    findings_count=len(findings),
                    current_url=t.normalized_url,
                )

    except Exception as exc:
        with _scan_lock:
            _active_scan = LiveScanStatus(
                is_running=False,
                engagement_id=engagement_id,
                stage="ERROR",
                progress_percent=0,
                error_message=str(exc),
            )
    finally:
        _cancel_requested.clear()


@router.post("/start", response_model=LiveScanStatus, status_code=status.HTTP_202_ACCEPTED)
def start_scan(
    payload: ScanStartRequest,
    background_tasks: BackgroundTasks,
    analyst: UserResponse = Depends(get_current_analyst),
    _rate_limit: None = Depends(rate_limit_guard),
    repo: Repository = Depends(get_repository),
) -> LiveScanStatus:
    """Initiate a bounded defensive scan against an explicitly authorized target."""
    global _active_scan, _cancel_requested

    try:
        eng = repo.get_engagement(payload.engagement_id, owner_id=analyst.username)
    except RecordNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Target engagement '{payload.engagement_id}' not found.",
        ) from None

    # Strict defensive check: MUST BE AUTHORIZED
    if not eng.is_authorized:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Assessment Prohibited: Target scope does not have an explicit authorization record.",
        )

    if not payload.confirmed_authorized:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Analyst must explicitly confirm authorization checkbox before initiating scan.",
        )

    with _scan_lock:
        if _active_scan.is_running:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Another assessment scan is already in progress.",
            )
        _cancel_requested.clear()
        _active_scan = LiveScanStatus(
            is_running=True,
            engagement_id=payload.engagement_id,
            stage="INITIALIZING",
            progress_percent=5,
            current_url=eng.target_definition.normalized_url,
        )

    background_tasks.add_task(
        _run_scan_worker,
        payload.engagement_id,
        payload.max_depth,
        payload.max_pages,
        payload.rate_limit_rps,
    )

    return _active_scan


@router.get("/status", response_model=LiveScanStatus)
def get_live_scan_status(
    analyst: UserResponse = Depends(get_current_analyst),
    _rate_limit: None = Depends(rate_limit_guard),
    repo: Repository = Depends(get_repository),
) -> LiveScanStatus:
    """Retrieve real-time scan progress and telemetry."""
    with _scan_lock:
        if _active_scan.is_running and _active_scan.engagement_id:
            try:
                repo.get_engagement(_active_scan.engagement_id, owner_id=analyst.username)
            except RecordNotFoundError:
                # Active scan belongs to another tenant: return idle telemetry to prevent data leakage
                return LiveScanStatus(is_running=False)
        return _active_scan


@router.post("/cancel", response_model=LiveScanStatus)
def cancel_scan(
    analyst: UserResponse = Depends(get_current_analyst),
    _rate_limit: None = Depends(rate_limit_guard),
    repo: Repository = Depends(get_repository),
) -> LiveScanStatus:
    """Request early cancellation of an active assessment scan."""
    global _active_scan, _cancel_requested
    with _scan_lock:
        if not _active_scan.is_running:
            return _active_scan
        if _active_scan.engagement_id:
            try:
                repo.get_engagement(_active_scan.engagement_id, owner_id=analyst.username)
            except RecordNotFoundError:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Cannot cancel assessment scans belonging to another tenant.",
                ) from None
        _cancel_requested.set()
        _active_scan.is_running = False
        _active_scan.stage = "CANCELLED"
        return _active_scan


@router.get("/history/{engagement_id}", response_model=list[ScanRunResponse])
def get_scan_history(
    engagement_id: str,
    analyst: UserResponse = Depends(get_current_analyst),
    _rate_limit: None = Depends(rate_limit_guard),
    repo: Repository = Depends(get_repository),
) -> list[ScanRunResponse]:
    """Retrieve past scan runs for an engagement."""
    try:
        repo.get_engagement(engagement_id, owner_id=analyst.username)
    except RecordNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Target engagement '{engagement_id}' not found.",
        ) from None
    runs = repo.get_assessment_runs(engagement_id)
    return [
        ScanRunResponse(
            assessment_id=r["assessment_id"],
            engagement_id=r["engagement_id"],
            started_at=r["started_at"],
            completed_at=r["completed_at"],
            total_endpoints=r["total_endpoints"],
            total_checks_executed=r["total_checks_executed"],
            status="COMPLETED",
        )
        for r in runs
    ]
