"""Integration tests for the BountyPilot FastAPI backend."""

import os

import pytest
from fastapi.testclient import TestClient

from bountypilot.api.app import app
from bountypilot.api.database import get_database
from bountypilot.core.enums import Confidence, FindingStatus, Severity
from bountypilot.crawler.models import EndpointRecord
from bountypilot.findings.models import EvidenceItem, Finding
from bountypilot.storage.database import Database
from bountypilot.storage.repository import Repository


@pytest.fixture
def client(tmp_path: object) -> TestClient:
    """Fixture providing isolated database and API TestClient."""
    db_file = str(tmp_path) + "/test_api.db"
    os.environ["BOUNTYPILOT_DB"] = db_file
    get_database.cache_clear()

    db = Database(db_file)
    db.init_schema()
    return TestClient(app)


def test_api_health(client: TestClient) -> None:
    res = client.get("/api/health")
    assert res.status_code == 200
    assert res.json()["status"] == "ok"


def test_auth_flow(client: TestClient) -> None:
    res = client.post(
        "/api/auth/login", json={"username": "AliceSec", "password": "securepassword"}
    )
    assert res.status_code == 200
    data = res.json()
    assert data["username"] == "AliceSec"
    assert "token" in data

    token = data["token"]
    res_me = client.get(f"/api/auth/me?token={token}")
    assert res_me.status_code == 200
    assert res_me.json()["username"] == "AliceSec"


def test_target_creation_and_authorization(client: TestClient) -> None:
    # 1. Create target without authorization
    create_payload = {
        "name": "Test Local Engagement",
        "description": "Authorized QA test target",
        "raw_target": "https://test.example.com:8443",
        "allow_subdomains": False,
        "allow_private_network": False,
        "allowed_ports": [8443],
    }
    res = client.post("/api/targets", json=create_payload)
    assert res.status_code == 201
    eng_data = res.json()
    assert eng_data["name"] == "Test Local Engagement"
    assert eng_data["is_authorized"] is False
    eng_id = eng_data["engagement_id"]

    # 2. Scan attempt must fail with 403 Forbidden
    scan_req = {
        "engagement_id": eng_id,
        "max_depth": 1,
        "max_pages": 10,
        "rate_limit_rps": 1.0,
        "confirmed_authorized": True,
    }
    scan_res = client.post("/api/scans/start", json=scan_req)
    assert scan_res.status_code == 403
    assert "Assessment Prohibited" in scan_res.json()["detail"]

    # 3. Explicit authorization
    auth_payload = {
        "analyst_name": "Alice AppSec",
        "confirmed": True,
    }
    auth_res = client.post(f"/api/targets/{eng_id}/authorize", json=auth_payload)
    assert auth_res.status_code == 200
    assert auth_res.json()["is_authorized"] is True


def test_diagnostics_scope_check(client: TestClient) -> None:
    # Test ScopeGuard evaluation via API
    check_payload = {
        "target_url": "https://127.0.0.1:8443",
        "candidate_url": "https://127.0.0.1:8443/api/users",
        "allow_subdomains": False,
        "allow_private_network": True,
        "allowed_ports": [8443],
    }
    res = client.post("/api/diagnostics/scope-check", json=check_payload)
    assert res.status_code == 200
    data = res.json()
    assert data["allowed"] is True

    # Out of scope host
    check_payload["candidate_url"] = "https://evil.external.com/steal"
    res_out = client.post("/api/diagnostics/scope-check", json=check_payload)
    assert res_out.status_code == 200
    assert res_out.json()["allowed"] is False


def test_openapi_route_import(client: TestClient) -> None:
    # Create target
    eng_res = client.post(
        "/api/targets",
        json={
            "name": "Swagger Target",
            "raw_target": "https://api.example.com",
            "analyst_name": "Analyst 1",
        },
    )
    eng_id = eng_res.json()["engagement_id"]

    spec = {
        "openapi": "3.0.0",
        "info": {"title": "Sample API", "version": "1.0"},
        "paths": {
            "/login": {"get": {"summary": "Login page"}},
            "/api/v1/profile": {"get": {"summary": "Profile"}},
        },
    }
    import_payload = {
        "engagement_id": eng_id,
        "spec_content": __import__("json").dumps(spec),
    }
    res = client.post("/api/routes/import-openapi", json=import_payload)
    assert res.status_code == 200
    assert res.json()["imported_count"] == 2

    routes_res = client.get(f"/api/routes?engagement_id={eng_id}")
    assert routes_res.status_code == 200
    assert len(routes_res.json()) >= 2


def test_findings_and_reports(client: TestClient) -> None:
    # Seed engagement and finding
    eng_res = client.post(
        "/api/targets",
        json={
            "name": "Report Target",
            "raw_target": "https://report.local",
            "analyst_name": "Lead Auditor",
        },
    )
    eng_id = eng_res.json()["engagement_id"]

    db_path = os.environ["BOUNTYPILOT_DB"]
    db = Database(db_path)
    repo = Repository(db)

    ep = EndpointRecord(url="https://report.local/test", method="GET", status_code=200)
    repo.save_endpoints(eng_id, [ep])

    ev = EvidenceItem(url="https://report.local/test", snippet="Missing X-Frame-Options")
    finding = Finding(
        finding_id="BP-API-F01",
        engagement_id=eng_id,
        rule_id="HEADER_MISSING_XFO",
        title="Missing X-Frame-Options Header",
        description="Clickjacking defense is missing",
        category="Security Headers",
        severity=Severity.MEDIUM,
        confidence=Confidence.CONFIRMED,
        affected_urls=["https://report.local/test"],
        evidence_items=[ev],
        detection_method="Passive headers check",
        reproduction_steps="GET /test",
        impact="Clickjacking UI redress risk",
        remediation="Add X-Frame-Options: DENY",
        status=FindingStatus.OPEN,
    )
    repo.save_findings([finding])

    # 1. List findings
    f_res = client.get(f"/api/findings?engagement_id={eng_id}")
    assert f_res.status_code == 200
    assert len(f_res.json()) == 1

    # 2. Update status
    update_res = client.patch(
        "/api/findings/BP-API-F01/status",
        json={"status": "RESOLVED", "notes": "Confirmed by Alice"},
    )
    assert update_res.status_code == 200
    assert update_res.json()["status"] == "Resolved"

    # 3. Test reports
    html_res = client.get(f"/api/reports/{eng_id}/html")
    assert html_res.status_code == 200
    assert "<html" in html_res.text

    json_res = client.get(f"/api/reports/{eng_id}/json")
    assert json_res.status_code == 200
    assert "findings" in json_res.json()

    md_res = client.get(f"/api/reports/{eng_id}/markdown")
    assert md_res.status_code == 200
    assert "# BountyPilot Security Assessment Report" in md_res.text

    pdf_res = client.get(f"/api/reports/{eng_id}/pdf")
    assert pdf_res.status_code == 200
    assert pdf_res.headers["content-type"] == "application/pdf"
    assert pdf_res.content.startswith(b"%PDF")
