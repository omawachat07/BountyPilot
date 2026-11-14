"""Unit tests for the Fix-and-Retest engine."""

import httpx

from bountypilot.core.enums import AssessmentStatus, Confidence, FindingStatus, Severity
from bountypilot.core.models import AuthorizationRecord, TargetDefinition
from bountypilot.crawler.models import EndpointRecord
from bountypilot.engagements.models import Engagement
from bountypilot.findings.models import EvidenceItem, Finding
from bountypilot.findings.retest import RetestEngine
from bountypilot.storage.database import Database
from bountypilot.storage.repository import Repository


def test_retest_finding_resolved(tmp_path: object) -> None:
    """Verify that when a vulnerability is fixed, RetestEngine reports RESOLVED."""
    db_file = str(tmp_path) + "/retest_test.db"
    db = Database(db_file)
    repo = Repository(db)

    # Setup engagement
    target = TargetDefinition(
        raw_target="https://app.local",
        normalized_url="https://app.local/",
        scheme="https",
        hostname="app.local",
        port=443,
        allow_private_network=True,
    )
    auth = AuthorizationRecord(analyst_name="Test Analyst", target_summary="https://app.local/")
    eng = Engagement(
        name="Retest Test Engagement",
        target_definition=target,
        authorization=auth,
        status=AssessmentStatus.COMPLETED,
    )
    repo.save_engagement(eng)

    ep = EndpointRecord(
        url="https://app.local/login",
        method="GET",
        status_code=200,
        content_type="text/html",
        byte_size=500,
    )
    repo.save_endpoints(eng.engagement_id, [ep])

    # Initial finding: Missing Content-Security-Policy
    ev = EvidenceItem(url=ep.url, snippet="Content-Security-Policy header is absent.")
    f = Finding(
        finding_id="BP-TEST-001",
        engagement_id=eng.engagement_id,
        rule_id="HEADER_MISSING_CSP",
        title="Missing Content-Security-Policy Header",
        description="CSP is absent",
        category="Security Headers",
        severity=Severity.LOW,
        confidence=Confidence.CONFIRMED,
        affected_urls=[ep.url],
        evidence_items=[ev],
        detection_method="Passive headers",
        reproduction_steps="GET /login",
        impact="XSS defense degraded",
        remediation="Add Content-Security-Policy header",
        status=FindingStatus.OPEN,
    )
    repo.save_findings([f])

    # Mock response where remediation HAS been applied (CSP header is now present)
    def clean_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={
                "Content-Security-Policy": "default-src 'self'",
                "Strict-Transport-Security": "max-age=31536000",
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "strict-origin-when-cross-origin",
                "Permissions-Policy": "geolocation=()",
            },
            text="<html>Clean Login</html>",
        )

    from bountypilot.scope.resolver import MockDNSResolver

    mock_dns = MockDNSResolver({"app.local": ["127.0.0.1"]})
    transport = httpx.MockTransport(clean_handler)

    engine = RetestEngine(repo, dns_resolver=mock_dns, transport=transport)
    result = engine.retest_finding("BP-TEST-001", analyst_note="Developer added CSP")

    assert result.outcome == "RESOLVED", (
        f"Outcome: {result.outcome}, error: {result.new_evidence}, details: {result.details}"
    )
    assert result.new_status == FindingStatus.RESOLVED
    assert "Verified clean" in result.new_evidence

    # Check DB updated
    updated_f = repo.get_finding("BP-TEST-001")
    assert updated_f is not None
    assert updated_f.status == FindingStatus.RESOLVED


def test_retest_sensitive_git_finding(tmp_path: object) -> None:
    """Verify retest workflow for SENSITIVE_GIT_EXPOSED finding."""
    from bountypilot.scope.resolver import MockDNSResolver

    db = Database(str(tmp_path) + "/retest_git.db")
    repo = Repository(db)

    target = TargetDefinition(
        raw_target="https://app.local",
        normalized_url="https://app.local/",
        scheme="https",
        hostname="app.local",
        port=443,
        allow_private_network=True,
    )
    auth = AuthorizationRecord(analyst_name="Tester", target_summary="https://app.local/")
    eng = Engagement(
        name="Git Retest Engagement",
        target_definition=target,
        authorization=auth,
        status=AssessmentStatus.COMPLETED,
    )
    repo.save_engagement(eng)

    git_url = "https://app.local/.git/HEAD"
    repo.save_endpoints(
        eng.engagement_id,
        [
            EndpointRecord(
                url=git_url, method="GET", status_code=200, content_type="text/plain", byte_size=30
            )
        ],
    )

    finding = Finding(
        finding_id="BP-GIT-001",
        engagement_id=eng.engagement_id,
        rule_id="SENSITIVE_GIT_EXPOSED",
        title="Exposed Git Repository Metadata (/.git/HEAD)",
        description="Git repository metadata is publicly accessible.",
        category="Source Code Exposure",
        severity=Severity.CRITICAL,
        confidence=Confidence.CONFIRMED,
        affected_urls=[git_url],
        evidence_items=[EvidenceItem(url=git_url, snippet="ref: refs/heads/main")],
        detection_method="HTTP GET",
        reproduction_steps=f"curl -s {git_url}",
        impact="Source code leakage",
        remediation="Block access to .git",
        status=FindingStatus.OPEN,
    )
    repo.save_findings([finding])

    mock_dns = MockDNSResolver({"app.local": ["127.0.0.1"]})

    # Case 1: Still exposed -> PERSISTS
    vuln_transport = httpx.MockTransport(
        lambda _req: httpx.Response(
            200, headers={"content-type": "text/plain"}, text="ref: refs/heads/main\n"
        )
    )
    engine_vuln = RetestEngine(repo, dns_resolver=mock_dns, transport=vuln_transport)
    res_vuln = engine_vuln.retest_finding("BP-GIT-001")
    assert res_vuln.outcome == "PERSISTS"
    assert res_vuln.new_status == FindingStatus.OPEN

    # Case 2: Fixed (returns 404) -> RESOLVED
    fixed_transport = httpx.MockTransport(
        lambda _req: httpx.Response(
            404, headers={"content-type": "text/html"}, text="404 Not Found"
        )
    )
    engine_fixed = RetestEngine(repo, dns_resolver=mock_dns, transport=fixed_transport)
    res_fixed = engine_fixed.retest_finding("BP-GIT-001")
    assert res_fixed.outcome == "RESOLVED"
    assert res_fixed.new_status == FindingStatus.RESOLVED

    updated = repo.get_finding("BP-GIT-001")
    assert updated is not None
    assert updated.status == FindingStatus.RESOLVED
