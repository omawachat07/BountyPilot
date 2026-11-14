"""Comprehensive unit tests for AI routes and AIService branches."""

import os
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from bountypilot.ai.service import AIService
from bountypilot.api.app import app
from bountypilot.api.database import get_database, get_repository
from bountypilot.api.security import create_session_token
from bountypilot.core.enums import AssessmentStatus, Confidence, FindingStatus, Severity
from bountypilot.core.models import TargetDefinition
from bountypilot.engagements.models import Engagement
from bountypilot.findings.models import EvidenceItem, Finding
from bountypilot.storage.database import Database
from bountypilot.storage.repository import Repository


def test_ai_service_providers_and_branches() -> None:
    # 1. Test different provider env vars
    with patch.dict(os.environ, {"GEMINI_API_KEY": "gemini-123"}, clear=True):
        svc = AIService()
        assert svc.is_available is True
        assert svc.active_provider == "Google Gemini"

    with patch.dict(os.environ, {"OPENAI_API_KEY": "sk-123"}, clear=True):
        svc = AIService()
        assert svc.is_available is True
        assert svc.active_provider == "OpenAI"

    with patch.dict(os.environ, {"ANTHROPIC_API_KEY": "claude-123"}, clear=True):
        svc = AIService()
        assert svc.is_available is True
        assert svc.active_provider == "Anthropic Claude"

    with patch.dict(os.environ, {}, clear=True):
        svc = AIService()
        assert svc.is_available is False
        assert svc.active_provider == "none"

    # 2. Test analyze_finding with active provider
    with patch.dict(os.environ, {"GEMINI_API_KEY": "gemini-123"}, clear=True):
        svc = AIService()
        f = Finding(
            engagement_id="eng-1",
            rule_id="SEC_HDR_NO_CSP",
            title="Missing CSP",
            description="CSP missing",
            category="headers",
            severity=Severity.HIGH,
            confidence=Confidence.CONFIRMED,
            detection_method="passive",
            reproduction_steps="GET /",
            impact="XSS vulnerability",
            remediation="Add Content-Security-Policy",
            heuristic_score=7.0,
            status=FindingStatus.OPEN,
            affected_urls=["https://example.com/app"],
        )
        res = svc.analyze_finding(f)
        assert res.is_ai_generated is True
        assert res.provider == "Google Gemini"
        assert "Google Gemini" in res.provider

    # 3. Test false positive triage heuristics
    svc_no_key = AIService()

    # Cookie rule with loopback URL
    f_cookie_local = Finding(
        engagement_id="eng-1",
        rule_id="COOKIE_NO_SECURE",
        title="Cookie Without Secure Flag",
        description="Cookie insecure",
        category="cookies",
        severity=Severity.LOW,
        confidence=Confidence.CONFIRMED,
        detection_method="passive",
        reproduction_steps="GET /",
        impact="Insecure cookie",
        remediation="Add Secure flag",
        heuristic_score=3.0,
        status=FindingStatus.OPEN,
        affected_urls=["http://127.0.0.1:8000/api"],
        evidence_items=[],
    )
    fp_local = svc_no_key.assess_false_positive(f_cookie_local)
    assert any("loopback" in ind.lower() for ind in fp_local.false_positive_indicators)

    # SQL Injection with informational confidence
    f_sqli_info = Finding(
        engagement_id="eng-1",
        rule_id="INJ_SQL_BLIND",
        title="Blind SQL Injection",
        description="Possible SQLi",
        category="injection",
        severity=Severity.CRITICAL,
        confidence=Confidence.INFORMATIONAL,
        detection_method="passive",
        reproduction_steps="GET /?id=1",
        impact="DB compromise",
        remediation="Parametrize queries",
        heuristic_score=9.0,
        status=FindingStatus.OPEN,
        affected_urls=["https://example.com/search"],
        evidence_items=[],
    )
    fp_sqli = svc_no_key.assess_false_positive(f_sqli_info)
    assert any("parameter name pattern" in ind for ind in fp_sqli.false_positive_indicators)

    # 4. Test remediation generation branches
    f_sqli = Finding(
        engagement_id="eng-1",
        rule_id="INJ_SQL_ERROR",
        title="SQL Error Injection",
        description="Error detected",
        category="injection",
        severity=Severity.HIGH,
        confidence=Confidence.CONFIRMED,
        detection_method="active",
        reproduction_steps="GET /?id='",
        impact="DB compromise",
        remediation="Fix query",
        heuristic_score=8.5,
        status=FindingStatus.OPEN,
    )
    rem_sqli = svc_no_key.generate_remediation(f_sqli)
    assert "Python (SQLAlchemy / Param)" in rem_sqli.framework_recommendations

    f_cookie = Finding(
        engagement_id="eng-1",
        rule_id="COOKIE_INSECURE_SAMESITE",
        title="Insecure SameSite",
        description="SameSite none",
        category="cookies",
        severity=Severity.LOW,
        confidence=Confidence.CONFIRMED,
        detection_method="passive",
        reproduction_steps="GET /",
        impact="CSRF risk",
        remediation="Set SameSite=Lax",
        heuristic_score=2.5,
        status=FindingStatus.OPEN,
    )
    rem_cookie = svc_no_key.generate_remediation(f_cookie)
    assert "Express / Node.js" in rem_cookie.framework_recommendations

    f_other = Finding(
        engagement_id="eng-1",
        rule_id="UNKNOWN_RULE_99",
        title="Unknown Finding",
        description="desc",
        category="misc",
        severity=Severity.LOW,
        confidence=Confidence.CONFIRMED,
        detection_method="passive",
        reproduction_steps="steps",
        impact="impact",
        remediation="fix",
        heuristic_score=1.0,
        status=FindingStatus.OPEN,
    )
    rem_other = svc_no_key.generate_remediation(f_other)
    assert "General Defensive Pattern" in rem_other.framework_recommendations


def test_ai_api_routes(tmp_path: pytest.TempPathFactory) -> None:
    db_file = tmp_path / "ai_test.db"
    db = Database(str(db_file))
    repo = Repository(db)

    app.dependency_overrides[get_database] = lambda: db
    app.dependency_overrides[get_repository] = lambda: repo

    client = TestClient(app)
    token = create_session_token(username="Operator")
    headers = {"Authorization": f"Bearer {token}"}

    try:
        # Status endpoint
        r_status = client.get("/api/ai/status", headers=headers)
        assert r_status.status_code == 200
        assert "supported_capabilities" in r_status.json()

        # Create test engagement & finding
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
            name="AI Eng",
            description="Testing AI API",
            target_definition=tdef,
            status=AssessmentStatus.COMPLETED,
            owner_id="Operator",
        )
        repo.save_engagement(eng)

        f = Finding(
            engagement_id=eng.engagement_id,
            rule_id="SEC_HDR_NO_HSTS",
            title="Missing HSTS",
            description="HSTS header is absent",
            category="security_headers",
            severity=Severity.MEDIUM,
            confidence=Confidence.CONFIRMED,
            detection_method="passive",
            reproduction_steps="GET /",
            impact="Potential downgrade attack",
            remediation="Add Strict-Transport-Security",
            heuristic_score=4.0,
            status=FindingStatus.OPEN,
            affected_urls=["http://127.0.0.1:8000/"],
            evidence_items=[EvidenceItem(url="http://127.0.0.1:8000/", snippet="Server: test")],
        )
        repo.save_findings([f])

        # Analyze route
        r_an = client.post(f"/api/ai/analyze-finding/{f.finding_id}", headers=headers)
        assert r_an.status_code == 200
        assert r_an.json()["finding_id"] == f.finding_id

        # False positive route
        r_fp = client.post(f"/api/ai/false-positive/{f.finding_id}", headers=headers)
        assert r_fp.status_code == 200
        assert r_fp.json()["finding_id"] == f.finding_id

        # Remediation route
        r_rem = client.post(f"/api/ai/remediation/{f.finding_id}?framework=auto", headers=headers)
        assert r_rem.status_code == 200
        assert r_rem.json()["finding_id"] == f.finding_id

        # Priority route
        r_prio = client.post(
            f"/api/ai/priority/{f.finding_id}?asset_criticality=high", headers=headers
        )
        assert r_prio.status_code == 200
        assert r_prio.json()["finding_id"] == f.finding_id

        # Draft summary route
        r_sum = client.post(
            "/api/ai/draft-report-summary",
            json={
                "program_name": "Acme Bug Bounty",
                "target_url": "https://acme.com",
                "findings_count": 3,
                "critical_count": 1,
                "high_count": 1,
            },
            headers=headers,
        )
        assert r_sum.status_code == 200
        assert "Acme Bug Bounty" in r_sum.json()["summary"]

        # 404 error cases
        r_404_an = client.post("/api/ai/analyze-finding/nonexistent-id", headers=headers)
        assert r_404_an.status_code == 404

        r_404_fp = client.post("/api/ai/false-positive/nonexistent-id", headers=headers)
        assert r_404_fp.status_code == 404

        r_404_rem = client.post("/api/ai/remediation/nonexistent-id", headers=headers)
        assert r_404_rem.status_code == 404

        r_404_prio = client.post("/api/ai/priority/nonexistent-id", headers=headers)
        assert r_404_prio.status_code == 404

    finally:
        app.dependency_overrides.clear()
        db.close()
