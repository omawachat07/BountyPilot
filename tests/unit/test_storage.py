"""Unit tests for SQLite persistence layer and repository operations (M7)."""

import os
import tempfile

import pytest

from bountypilot.analyzers.orchestrator import AssessmentResult, CheckExecution
from bountypilot.core.enums import (
    AssessmentStatus,
    AuditEventType,
    CheckStatus,
    Confidence,
    FindingStatus,
    Severity,
)
from bountypilot.core.exceptions import RecordNotFoundError
from bountypilot.core.models import AuditEvent, AuthorizationRecord, TargetDefinition
from bountypilot.crawler.models import EndpointRecord
from bountypilot.engagements.models import Engagement
from bountypilot.findings.models import EvidenceItem, Finding
from bountypilot.storage.database import Database
from bountypilot.storage.repository import Repository


@pytest.fixture
def temp_repo() -> tuple[Repository, str]:
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    db = Database(path)
    repo = Repository(db)
    yield repo, path
    db.close()
    if os.path.exists(path):
        os.remove(path)


def test_engagement_crud_and_cascade_delete(temp_repo: tuple[Repository, str]) -> None:
    """Verify engagement creation, retrieval, listing, and cascade deletion."""
    repo, _ = temp_repo

    target = TargetDefinition(
        raw_target="https://target.local:8443/app",
        normalized_url="https://target.local:8443/app",
        scheme="https",
        hostname="target.local",
        port=8443,
        path="/app",
        allow_subdomains=True,
        allow_private_network=True,
        allowed_ports=[8443, 443],
    )
    auth = AuthorizationRecord(
        analyst_name="Test Analyst",
        target_summary="https://target.local:8443/app",
    )
    eng = Engagement(
        name="Target Audit",
        description="Internal assessment",
        target_definition=target,
        authorization=auth,
        status=AssessmentStatus.PENDING,
    )

    # Save
    repo.save_engagement(eng)

    # Retrieve
    loaded = repo.get_engagement(eng.engagement_id)
    assert loaded.name == "Target Audit"
    assert loaded.target_definition.hostname == "target.local"
    assert loaded.target_definition.port == 8443
    assert loaded.is_authorized
    assert loaded.authorization is not None
    assert loaded.authorization.analyst_name == "Test Analyst"

    # List
    all_engs = repo.list_engagements()
    assert len(all_engs) == 1
    assert all_engs[0].engagement_id == eng.engagement_id

    # Cascade Delete
    assert repo.delete_engagement(eng.engagement_id) is True
    with pytest.raises(RecordNotFoundError):
        repo.get_engagement(eng.engagement_id)


def test_audit_events_persistence(temp_repo: tuple[Repository, str]) -> None:
    """Verify persisting and retrieving audit events."""
    repo, _ = temp_repo

    target = TargetDefinition(
        raw_target="https://app.example.com",
        normalized_url="https://app.example.com/",
        scheme="https",
        hostname="app.example.com",
        port=443,
    )
    eng = Engagement(name="Audit Test", target_definition=target)
    repo.save_engagement(eng)

    event1 = AuditEvent(
        engagement_id=eng.engagement_id,
        event_type=AuditEventType.ENGAGEMENT_CREATED,
        description="Created engagement",
        details={"key": "val1"},
    )
    event2 = AuditEvent(
        engagement_id=eng.engagement_id,
        event_type=AuditEventType.AUTHORIZATION_RECORDED,
        description="Authorized",
        details={"key": "val2"},
    )
    repo.save_audit_event(event1)
    repo.save_audit_event(event2)

    history = repo.get_audit_events(eng.engagement_id)
    assert len(history) == 2
    assert history[0].event_type == AuditEventType.ENGAGEMENT_CREATED
    assert history[1].event_type == AuditEventType.AUTHORIZATION_RECORDED
    assert history[1].details["key"] == "val2"


def test_endpoints_and_findings_persistence(temp_repo: tuple[Repository, str]) -> None:
    """Verify persisting endpoints, assessment runs, findings, and status updates."""
    repo, _ = temp_repo

    target = TargetDefinition(
        raw_target="https://app.example.com",
        normalized_url="https://app.example.com/",
        scheme="https",
        hostname="app.example.com",
        port=443,
    )
    eng = Engagement(name="Full Test", target_definition=target)
    repo.save_engagement(eng)

    # Endpoints
    ep = EndpointRecord(
        url="https://app.example.com/login",
        method="GET",
        status_code=200,
        content_type="text/html",
        byte_size=512,
        response_time_ms=25.0,
        headers={"Server": "Test"},
        discovered_links=["https://app.example.com/about"],
    )
    repo.save_endpoints(eng.engagement_id, [ep])
    loaded_eps = repo.get_endpoints(eng.engagement_id)
    assert len(loaded_eps) == 1
    assert loaded_eps[0].url == "https://app.example.com/login"

    # Assessment Run
    chk = CheckExecution(
        analyzer_id="passive.headers",
        analyzer_name="Headers Analyzer",
        endpoint_url=ep.url,
        status=CheckStatus.FAILED,
        duration_ms=5.0,
        findings_count=1,
    )
    run_res = AssessmentResult(
        engagement_id=eng.engagement_id,
        total_endpoints=1,
        total_checks_executed=1,
        checks=[chk],
    )
    repo.save_assessment_run(run_res)
    loaded_checks = repo.get_latest_checks(eng.engagement_id)
    assert len(loaded_checks) == 1
    assert loaded_checks[0].analyzer_id == "passive.headers"

    # Finding & Evidence
    ev = EvidenceItem(url=ep.url, snippet="Missing CSP header")
    finding = Finding(
        finding_id="BP-TEST-001",
        engagement_id=eng.engagement_id,
        rule_id="SEC_HDR_NO_CSP",
        title="Missing CSP",
        description="No CSP",
        category="Headers",
        severity=Severity.LOW,
        confidence=Confidence.CONFIRMED,
        affected_urls=[ep.url],
        evidence_items=[ev],
        detection_method="Passive",
        reproduction_steps="GET /login",
        impact="Low",
        remediation="Add CSP",
        status=FindingStatus.OPEN,
    )
    repo.save_findings([finding])

    findings_loaded = repo.get_findings(eng.engagement_id)
    assert len(findings_loaded) == 1
    assert findings_loaded[0].finding_id == "BP-TEST-001"
    assert len(findings_loaded[0].evidence_items) == 1
    assert findings_loaded[0].evidence_items[0].snippet == "Missing CSP header"

    # Update Finding Status
    repo.update_finding_status("BP-TEST-001", FindingStatus.RESOLVED, notes="Added header in nginx")
    updated_findings = repo.get_findings(eng.engagement_id)
    assert updated_findings[0].status == FindingStatus.RESOLVED
    assert updated_findings[0].status_notes == "Added header in nginx"
