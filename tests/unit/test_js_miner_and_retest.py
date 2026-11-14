"""Unit tests for JavaScript Endpoint Miner and Fix-and-Retest API route."""

from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from bountypilot.api.app import app
from bountypilot.api.database import get_database, get_repository
from bountypilot.api.security import create_session_token
from bountypilot.core.enums import AssessmentStatus, Confidence, FindingStatus, Severity
from bountypilot.core.models import TargetDefinition
from bountypilot.crawler.js_miner import JSEndpointMiner
from bountypilot.engagements.models import Engagement
from bountypilot.findings.models import Finding
from bountypilot.findings.retest import RetestResult
from bountypilot.scope.guard import ScopeGuard
from bountypilot.storage.database import Database
from bountypilot.storage.repository import Repository


def test_js_miner_static_asset_detection() -> None:
    miner = JSEndpointMiner()
    assert miner._is_static_asset("https://example.com/bundle.js") is True
    assert miner._is_static_asset("/assets/logo.png?v=123") is True
    assert miner._is_static_asset("style.css") is True
    assert miner._is_static_asset("/api/v1/users") is False
    assert miner._is_static_asset("/rest/products/list") is False


def test_js_miner_extract_routes_from_js() -> None:
    guard = ScopeGuard(target_url="http://127.0.0.1:8000", allow_private_network=True)
    miner = JSEndpointMiner(scope_guard=guard)

    js_code = """
    // API routes
    const usersUrl = '/api/users';
    const profileUrl = '/rest/account/profile';
    const badExternal = 'http://127.0.0.1:9999/api/steal';

    // Axios & Fetch
    axios.get('/api/orders/list');
    fetch('/api/v1/inventory');

    // Variable templates to ignore
    const dynamic = '/api/${userId}';
    const ignoredAsset = '/assets/main.css';
    """

    routes = miner.extract_routes_from_js(js_code, base_url="http://127.0.0.1:8000")
    assert "http://127.0.0.1:8000/api/users" in routes
    assert "http://127.0.0.1:8000/rest/account/profile" in routes
    assert "http://127.0.0.1:8000/api/orders/list" in routes
    assert "http://127.0.0.1:8000/api/v1/inventory" in routes
    # Different port 9999 should be filtered by ScopeGuard default allowed port
    assert not any(":9999" in r for r in routes)


def test_js_miner_mine_script_tags() -> None:
    guard = ScopeGuard(target_url="http://127.0.0.1:8000", allow_private_network=True)
    miner = JSEndpointMiner(scope_guard=guard)

    html = """
    <html>
      <head>
        <script src="/static/app.bundle.js"></script>
      </head>
      <body><h1>Test App</h1></body>
    </html>
    """

    mock_client = MagicMock()
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.text = "const checkout = '/api/checkout';"
    mock_client.get.return_value = mock_resp

    routes = miner.mine_script_tags(
        html_text=html,
        page_url="http://127.0.0.1:8000/dashboard",
        client=mock_client,
    )

    assert "http://127.0.0.1:8000/api/checkout" in routes


def test_retest_api_route(tmp_path: pytest.TempPathFactory) -> None:
    db_file = tmp_path / "retest_test.db"
    db = Database(str(db_file))
    repo = Repository(db)

    app.dependency_overrides[get_database] = lambda: db
    app.dependency_overrides[get_repository] = lambda: repo

    client = TestClient(app)
    token = create_session_token(username="Operator")
    headers = {"Authorization": f"Bearer {token}"}

    try:
        # 1. Retest non-existent finding returns 404
        r404 = client.post("/api/retest/fake-id", json={"analyst_note": "Testing"}, headers=headers)
        assert r404.status_code == 404
        assert "not found" in r404.json()["detail"].lower()

        # 2. Create engagement and finding
        tdef = TargetDefinition(
            raw_target="http://127.0.0.1:8000",
            normalized_url="http://127.0.0.1:8000",
            scheme="http",
            hostname="127.0.0.1",
            port=8000,
            path="",
            allow_private_network=True,
        )
        eng = Engagement(
            name="Retest Eng",
            description="Testing retest endpoint",
            target_definition=tdef,
            status=AssessmentStatus.COMPLETED,
            owner_id="Operator",
        )
        repo.save_engagement(eng)

        finding = Finding(
            engagement_id=eng.engagement_id,
            rule_id="SEC-HEADER-01",
            title="Missing HSTS",
            description="Strict-Transport-Security not present",
            category="security_headers",
            severity=Severity.MEDIUM,
            confidence=Confidence.CONFIRMED,
            detection_method="passive",
            reproduction_steps="GET /",
            impact="Medium",
            remediation="Add header",
            heuristic_score=5.0,
            status=FindingStatus.OPEN,
            affected_urls=["http://127.0.0.1:8000/"],
        )
        repo.save_findings([finding])

        # 3. Retest execution with mocked RetestEngine
        mock_result = RetestResult(
            finding_id=finding.finding_id,
            previous_status=FindingStatus.OPEN,
            new_status=FindingStatus.RESOLVED,
            outcome="Remediation Confirmed",
            endpoint_url="http://127.0.0.1:8000/",
            previous_evidence=["No HSTS header present"],
            new_evidence="Strict-Transport-Security: max-age=31536000",
            details={"status_code": 200},
        )

        with patch(
            "bountypilot.api.routes.retest.RetestEngine.retest_finding", return_value=mock_result
        ):
            res = client.post(
                f"/api/retest/{finding.finding_id}",
                json={"analyst_note": "Verified fix manually as well"},
                headers=headers,
            )
            assert res.status_code == 200
            data = res.json()
            assert data["finding_id"] == finding.finding_id
            assert data["outcome"] == "Remediation Confirmed"
            assert data["new_status"] == "Resolved"

        # 4. Retest finding belonging to another owner -> 404
        other_eng = Engagement(
            name="Other Eng",
            description="Other user",
            target_definition=tdef,
            status=AssessmentStatus.COMPLETED,
            owner_id="OtherAnalyst",
        )
        repo.save_engagement(other_eng)
        other_finding = Finding(
            engagement_id=other_eng.engagement_id,
            rule_id="SEC-02",
            title="Other finding",
            description="desc",
            category="vuln",
            severity=Severity.LOW,
            confidence=Confidence.CONFIRMED,
            detection_method="passive",
            reproduction_steps="steps",
            impact="low",
            remediation="fix",
            heuristic_score=2.0,
            status=FindingStatus.OPEN,
        )
        repo.save_findings([other_finding])

        res_other = client.post(
            f"/api/retest/{other_finding.finding_id}",
            json={"analyst_note": "Attempt unauthorized retest"},
            headers=headers,
        )
        assert res_other.status_code == 404

    finally:
        app.dependency_overrides.clear()
        db.close()
