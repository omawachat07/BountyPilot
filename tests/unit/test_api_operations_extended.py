"""Unit tests for Scans, Dashboard, Interop, and Recon API routes."""

from __future__ import annotations

import os
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from bountypilot.api.app import app
from bountypilot.api.database import get_database
from bountypilot.api.routes.scans import _active_scan, _scan_lock
from bountypilot.core.enums import AssessmentStatus, Confidence, FindingStatus, Severity
from bountypilot.core.models import AuthorizationRecord, TargetDefinition
from bountypilot.engagements.models import Engagement
from bountypilot.findings.models import EvidenceItem, Finding
from bountypilot.recon.base import ExecutionStatus, ToolExecutionResult
from bountypilot.storage.database import Database
from bountypilot.storage.repository import Repository


@pytest.fixture
def client(tmp_path: object) -> TestClient:
    """Fixture providing isolated database and API TestClient."""
    db_file = str(tmp_path) + "/test_api_extended.db"
    os.environ["BOUNTYPILOT_DB"] = db_file
    get_database.cache_clear()

    db = Database(db_file)
    db.init_schema()
    return TestClient(app)


@pytest.fixture
def sample_engagement() -> str:
    """Create a sample authorized engagement in the database and return its ID."""
    db = get_database()
    repo = Repository(db)

    target = TargetDefinition(
        raw_target="https://api-test.example.com:8443",
        normalized_url="https://api-test.example.com:8443/",
        hostname="api-test.example.com",
        port=8443,
        scheme="https",
        is_ip=False,
        is_private_ip=False,
    )
    auth = AuthorizationRecord(
        analyst_name="Lead Auditor",
        target_summary="https://api-test.example.com:8443",
        authorization_evidence="Scope approval contract #101",
    )
    eng = Engagement(
        name="Target QA Engagement",
        description="Comprehensive QA test",
        target_definition=target,
        authorization=auth,
        status=AssessmentStatus.PENDING,
        owner_id="Operator",
    )
    repo.save_engagement(eng)
    return eng.engagement_id


# ==============================================================================
# SCANS API TESTS
# ==============================================================================


def test_scans_status_idle(client: TestClient) -> None:
    res = client.get("/api/scans/status")
    assert res.status_code == 200
    data = res.json()
    assert "is_running" in data


def test_scans_cancel_when_idle(client: TestClient) -> None:
    res = client.post("/api/scans/cancel")
    assert res.status_code == 200
    data = res.json()
    assert data["is_running"] is False


def test_scans_start_validation_errors(client: TestClient, sample_engagement: str) -> None:
    # 1. Non-existent engagement -> 404
    res = client.post(
        "/api/scans/start",
        json={"engagement_id": "non-existent-eng-12345", "confirmed_authorized": True},
    )
    assert res.status_code == 404

    # 2. Unconfirmed authorization -> 400
    res = client.post(
        "/api/scans/start",
        json={"engagement_id": sample_engagement, "confirmed_authorized": False},
    )
    assert res.status_code == 400
    assert "explicitly confirm authorization" in res.json()["detail"].lower()


def test_scans_lifecycle_and_history(client: TestClient, sample_engagement: str) -> None:
    # History for valid engagement initially empty
    res = client.get(f"/api/scans/history/{sample_engagement}")
    assert res.status_code == 200
    assert res.json() == []

    # History for invalid engagement -> 404
    res = client.get("/api/scans/history/missing-id")
    assert res.status_code == 404

    # Simulate active scan state
    global _active_scan
    with _scan_lock:
        _active_scan.is_running = True
        _active_scan.engagement_id = sample_engagement
        _active_scan.stage = "CRAWLING"

    # Start another scan while active -> 409 Conflict
    res = client.post(
        "/api/scans/start",
        json={"engagement_id": sample_engagement, "confirmed_authorized": True},
    )
    assert res.status_code == 409

    # Check status reports running
    res = client.get("/api/scans/status")
    assert res.status_code == 200
    assert res.json()["is_running"] is True

    # Cancel scan
    res = client.post("/api/scans/cancel")
    assert res.status_code == 200
    assert res.json()["is_running"] is False
    assert res.json()["stage"] == "CANCELLED"

    # Reset active scan
    with _scan_lock:
        _active_scan.is_running = False


def test_run_scan_worker_missing_engagement() -> None:
    import bountypilot.api.routes.scans as scans_module

    scans_module._run_scan_worker("missing-id-999", max_depth=1, max_pages=1, rate_limit_rps=5.0)
    assert scans_module._active_scan.stage == "ERROR"
    assert "not found" in (scans_module._active_scan.error_message or "").lower()
    with scans_module._scan_lock:
        scans_module._active_scan.is_running = False


# ==============================================================================
# DASHBOARD API TESTS
# ==============================================================================


def test_dashboard_overview_empty(client: TestClient) -> None:
    res = client.get("/api/dashboard/overview")
    assert res.status_code == 200
    data = res.json()
    assert data["is_empty_workspace"] is True
    assert "workspace" in data
    assert "reconnaissance" in data
    assert "vulnerability_assessment" in data


def test_dashboard_overview_with_data(client: TestClient, sample_engagement: str) -> None:
    db = get_database()
    repo = Repository(db)

    # Save a finding
    f = Finding(
        finding_id="BP-TEST-001",
        engagement_id=sample_engagement,
        rule_id="SEC_HDR_NO_CSP",
        title="Missing CSP",
        description="No CSP found",
        category="Security Headers",
        detection_method="Passive Header Inspection",
        reproduction_steps="1. Inspect headers.",
        impact="Clickjacking or MIME sniffing risk.",
        remediation="Add Content-Security-Policy header.",
        severity=Severity.HIGH,
        confidence=Confidence.CONFIRMED,
        status=FindingStatus.OPEN,
        affected_urls=["https://api-test.example.com:8443/"],
        evidence=[
            EvidenceItem(
                type="header", url="https://api-test.example.com:8443/", snippet="Server: test"
            )
        ],
    )
    repo.save_findings([f])

    from datetime import UTC, datetime

    from bountypilot.analyzers.orchestrator import AssessmentResult

    repo.save_assessment_run(
        AssessmentResult(
            assessment_id="run-101",
            engagement_id=sample_engagement,
            started_at=datetime.now(UTC),
            completed_at=datetime.now(UTC),
            total_endpoints=5,
            total_checks_executed=20,
            checks=[],
        )
    )

    res = client.get("/api/dashboard/overview")
    assert res.status_code == 200
    data = res.json()
    assert data["is_empty_workspace"] is False
    assert data["workspace"]["authorized_targets"] >= 1
    assert data["vulnerability_assessment"]["total_findings"] >= 1
    assert data["vulnerability_assessment"]["assessments_completed"] >= 1

    # Filtered by target_id
    res_filtered = client.get(f"/api/dashboard/overview?target_id={sample_engagement}")
    assert res_filtered.status_code == 200
    assert res_filtered.json()["vulnerability_assessment"]["total_findings"] >= 1


# ==============================================================================
# INTEROP (BURP) API TESTS
# ==============================================================================

BURP_ISSUES_XML = """<?xml version="1.0"?>
<issues burpVersion="2023.1.1">
  <issue>
    <name>Cross-site scripting (reflected)</name>
    <host ip="192.168.1.100">https://api-test.example.com:8443</host>
    <path>/search</path>
    <severity>High</severity>
    <confidence>Certain</confidence>
    <issueBackground>XSS vulnerability</issueBackground>
    <issueDetail>Payload reflected in response.</issueDetail>
  </issue>
</issues>
"""

BURP_TRAFFIC_XML = """<?xml version="1.0"?>
<items burpVersion="2023.1.1">
  <item>
    <url>https://api-test.example.com:8443/api/v1/users</url>
    <host ip="192.168.1.100">api-test.example.com</host>
    <port>8443</port>
    <protocol>https</protocol>
    <method>GET</method>
    <path>/api/v1/users</path>
    <status>200</status>
  </item>
</items>
"""


def test_interop_burp_import_and_export(client: TestClient, sample_engagement: str) -> None:
    # 1. Import issues on non-existent engagement -> 404
    res = client.post(
        "/api/interop/burp/import-issues",
        json={"engagement_id": "non-existent-eng", "xml_content": BURP_ISSUES_XML},
    )
    assert res.status_code == 404

    # 2. Import issues on valid engagement
    res = client.post(
        "/api/interop/burp/import-issues",
        json={"engagement_id": sample_engagement, "xml_content": BURP_ISSUES_XML},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["imported_count"] == 1

    # 3. Import traffic on non-existent engagement -> 404
    res = client.post(
        "/api/interop/burp/import-traffic",
        json={"engagement_id": "non-existent-eng", "xml_content": BURP_TRAFFIC_XML},
    )
    assert res.status_code == 404

    # 4. Import traffic on valid engagement
    res = client.post(
        "/api/interop/burp/import-traffic",
        json={"engagement_id": sample_engagement, "xml_content": BURP_TRAFFIC_XML},
    )
    assert res.status_code == 200
    assert res.json()["imported_count"] == 1

    # 5. Export XML
    res_xml = client.get(f"/api/interop/burp/export-xml/{sample_engagement}")
    assert res_xml.status_code == 200
    assert "xml" in res_xml.headers["content-type"]
    assert "Cross-site scripting" in res_xml.text

    # Export XML for non-existent -> 404
    assert client.get("/api/interop/burp/export-xml/missing").status_code == 404

    # 6. Export JSON
    res_json = client.get(f"/api/interop/burp/export-json/{sample_engagement}")
    assert res_json.status_code == 200
    assert "json" in res_json.headers["content-type"]
    assert len(res_json.json()) >= 1

    # Export JSON for non-existent -> 404
    assert client.get("/api/interop/burp/export-json/missing").status_code == 404


# ==============================================================================
# RECON API TESTS
# ==============================================================================


def test_recon_api_endpoints(client: TestClient, sample_engagement: str) -> None:
    # 1. Adapter statuses
    res = client.get("/api/recon/adapters/status")
    assert res.status_code == 200
    statuses = res.json()
    assert isinstance(statuses, list)
    assert any(s["name"] == "nuclei" for s in statuses)

    # 2. Get recon summary for valid engagement
    res_summary = client.get(f"/api/recon/{sample_engagement}")
    assert res_summary.status_code == 200
    assert res_summary.json()["engagement_id"] == sample_engagement

    # Get recon summary for missing engagement -> 404
    assert client.get("/api/recon/missing-id").status_code == 404

    # 3. Tool run on missing engagement -> 404
    res_run = client.post(
        "/api/recon/missing-id/tools/nuclei/run",
        json={"timeout": 10.0},
    )
    assert res_run.status_code == 404

    # 4. Tool run with unknown tool -> 404
    res_unknown = client.post(
        f"/api/recon/{sample_engagement}/tools/unknown-tool/run",
        json={"timeout": 10.0},
    )
    assert res_unknown.status_code == 404

    # 5. Tool run with mock adapter execution
    mock_result = ToolExecutionResult(
        tool_name="nuclei",
        tool_version="3.11.1",
        status=ExecutionStatus.COMPLETED,
        target="https://api-test.example.com:8443/",
        exit_code=0,
        duration_seconds=1.2,
        metadata={"findings": []},
    )
    with (
        patch("bountypilot.recon.adapters.ToolRegistry.get_adapter") as mock_get_adapter,
        patch(
            "bountypilot.recon.adapters.security.AdapterSecurityEnforcer.validate_adapter_execution"
        ),
    ):
        mock_adapter = MagicMock()
        mock_adapter.binary_name = "nuclei"
        mock_adapter.run.return_value = mock_result
        mock_get_adapter.return_value = mock_adapter

        res_exec = client.post(
            f"/api/recon/{sample_engagement}/tools/nuclei/run",
            json={"timeout": 10.0},
        )
        assert res_exec.status_code == 200
        assert res_exec.json()["tool"] == "nuclei"
        assert res_exec.json()["status"] == "COMPLETED"
