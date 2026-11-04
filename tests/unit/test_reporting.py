"""Unit and security tests for assessment reporting (M7)."""

import json

from bountypilot.analyzers.orchestrator import CheckExecution
from bountypilot.core.enums import CheckStatus, Confidence, FindingStatus, Severity
from bountypilot.core.models import AuthorizationRecord, TargetDefinition
from bountypilot.crawler.models import EndpointRecord
from bountypilot.engagements.models import Engagement
from bountypilot.findings.models import EvidenceItem, Finding
from bountypilot.reporting.html_reporter import generate_html_report
from bountypilot.reporting.json_reporter import generate_json_report
from bountypilot.reporting.markdown_reporter import generate_markdown_report
from bountypilot.reporting.models import ReportData


def make_report_data(target_url: str = "https://app.example.com") -> ReportData:
    """Construct mock ReportData for testing."""
    target = TargetDefinition(
        raw_target=target_url,
        normalized_url=target_url,
        scheme="https",
        hostname="app.example.com",
        port=443,
    )
    auth = AuthorizationRecord(
        analyst_name="Jane Security",
        target_summary=target_url,
    )
    eng = Engagement(
        name="Quarterly Audit",
        description="Assessment for Q3",
        target_definition=target,
        authorization=auth,
    )

    ep = EndpointRecord(
        url=f"{target_url}/profile",
        method="GET",
        status_code=200,
        content_type="text/html",
        byte_size=1200,
        response_time_ms=30.0,
        headers={"Server": "nginx", "Set-Cookie": "sessionid=[REDACTED]; HttpOnly"},
    )

    chk = CheckExecution(
        analyzer_id="passive.headers",
        analyzer_name="Security Headers",
        endpoint_url=ep.url,
        status=CheckStatus.FAILED,
        duration_ms=4.0,
        findings_count=1,
    )

    ev = EvidenceItem(
        url=ep.url,
        snippet="Set-Cookie: sessionid=[REDACTED]; HttpOnly; Secure absent",
    )

    finding = Finding(
        finding_id="BP-001",
        engagement_id=eng.engagement_id,
        rule_id="COOKIE_MISSING_SECURE",
        title="Cookie Missing Secure Flag",
        description="Session cookie missing Secure attribute",
        category="Session Management",
        severity=Severity.MEDIUM,
        confidence=Confidence.CONFIRMED,
        affected_urls=[ep.url],
        evidence_items=[ev],
        detection_method="Passive inspection",
        reproduction_steps="GET /profile",
        impact="Cleartext cookie interception",
        remediation="Add '; Secure' to Set-Cookie",
        cwe_id="CWE-614",
        heuristic_score=5.5,
        status=FindingStatus.OPEN,
    )

    return ReportData(
        engagement=eng,
        endpoints=[ep],
        checks=[chk],
        findings=[finding],
    )


def test_json_report_generation() -> None:
    """Verify JSON report structure and schema compliance."""
    data = make_report_data()
    json_str = generate_json_report(data)

    parsed = json.loads(json_str)
    assert parsed["engagement"]["name"] == "Quarterly Audit"
    assert parsed["engagement"]["target_definition"]["hostname"] == "app.example.com"
    assert len(parsed["endpoints"]) == 1
    assert len(parsed["findings"]) == 1
    assert parsed["findings"][0]["cwe_id"] == "CWE-614"
    assert len(parsed["limitations"]) > 0


def test_markdown_report_generation() -> None:
    """Verify Markdown report contains required executive and technical sections."""
    data = make_report_data()
    md_str = generate_markdown_report(data)

    assert "# BountyPilot Security Assessment Report: Quarterly Audit" in md_str
    assert "## 1. Executive Summary" in md_str
    assert "## 2. Scope and Authorization Record" in md_str
    assert "## 3. Assessment Telemetry" in md_str
    assert "## 4. Security Findings" in md_str
    assert "## 5. Discovered Endpoint Inventory" in md_str
    assert "## 6. Assessment Limitations & Boundaries" in md_str

    # Verify finding details
    assert "[Medium] Cookie Missing Secure Flag" in md_str
    assert "CWE-614" in md_str
    assert "sessionid=[REDACTED]" in md_str


def test_html_report_escaping_and_stored_xss_protection() -> None:
    """Security Invariant: Verify all target-controlled inputs are escaped in HTML reports."""
    # Construct report data with malicious XSS injection payloads in target URL, title, and evidence
    xss_payload = "<script>alert('xss_exploit')</script>"
    xss_url = f"https://app.example.com/test?q={xss_payload}"

    data = make_report_data(target_url=xss_url)
    data.findings[0].title = f"Title with XSS {xss_payload}"
    data.findings[0].evidence_items[0].snippet = f"Snippet with XSS {xss_payload}"

    html_str = generate_html_report(data)

    # Invariant: Raw script tags MUST NOT appear unescaped anywhere in the HTML report
    assert "<script>alert('xss_exploit')</script>" not in html_str

    # Must be escaped safely
    assert "&lt;script&gt;alert(" in html_str

    # Check structure
    assert "<!DOCTYPE html>" in html_str
    assert "<title>BountyPilot Report" in html_str
    assert "Executive Summary" in html_str
    assert "Assessment Limitations & Defenses" in html_str
