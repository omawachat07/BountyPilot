"""Unit and integration tests for finding accuracy, deduplication, and evidence provenance."""

import os
import tempfile
from datetime import UTC, datetime

from bountypilot.analyzers.base import RawFinding
from bountypilot.analyzers.cookies import CookieSecurityAnalyzer, classify_cookie_purpose
from bountypilot.analyzers.cors import CorsPolicyAnalyzer
from bountypilot.analyzers.headers import SecurityHeadersAnalyzer
from bountypilot.analyzers.sensitive_files import SensitiveFilesAnalyzer
from bountypilot.core.enums import Confidence, Severity
from bountypilot.engagements.models import AuthorizationRecord, Engagement, TargetDefinition
from bountypilot.evidence.redactor import sanitize_text_snippet
from bountypilot.findings.correlator import FindingCorrelator
from bountypilot.findings.models import EvidenceItem, Finding
from bountypilot.network.response import GuardedResponse
from bountypilot.reporting.markdown_reporter import generate_markdown_report
from bountypilot.reporting.models import ReportData
from bountypilot.reporting.pdf_reporter import generate_pdf_report
from bountypilot.storage.database import Database
from bountypilot.storage.repository import Repository


def test_duplicate_cleartext_login_findings_correlation() -> None:
    """
    Scenario 1: Detect duplicate rules for cleartext login forms.
    FORM_PASSWORD_OVER_HTTP and AUTH_CLEARTEXT_LOGIN_FORM must be correlated under
    a single root cause, with primary/supporting designation and mutual linking.
    """
    raw_findings = [
        RawFinding(
            rule_id="FORM_PASSWORD_OVER_HTTP",
            title="Password Form Served Over Cleartext HTTP",
            description="A password input form is served over unencrypted HTTP.",
            category="Transmission Security",
            severity=Severity.HIGH,
            confidence=Confidence.CONFIRMED,
            affected_url="http://127.0.0.1:3000/rest/user/login",
            evidence="<input type='password'> detected on HTTP",
            detection_method="Form inspection",
            reproduction_steps="Inspect form on /rest/user/login",
            impact="Credentials exposed in cleartext",
            remediation="Enforce HTTPS",
            response_status=200,
            method="GET",
        ),
        RawFinding(
            rule_id="AUTH_CLEARTEXT_LOGIN_FORM",
            title="Login Form or Password Field Served Over Insecure Cleartext HTTP",
            description="An HTML form containing a password input field is served over unencrypted HTTP.",
            category="Authentication Flaw",
            severity=Severity.HIGH,
            confidence=Confidence.CONFIRMED,
            affected_url="http://127.0.0.1:3000/rest/user/login",
            evidence="<form><input type='password'></form>",
            detection_method="Auth config inspection",
            reproduction_steps="Inspect auth form on /rest/user/login",
            impact="Cleartext credential interception",
            remediation="Enforce HTTPS",
            response_status=200,
            method="GET",
        ),
    ]

    findings = FindingCorrelator.correlate("eng-test-1", raw_findings)

    # Both distinct technical findings must be preserved (not deleted)
    assert len(findings) == 2
    f1 = next(f for f in findings if f.rule_id == "FORM_PASSWORD_OVER_HTTP")
    f2 = next(f for f in findings if f.rule_id == "AUTH_CLEARTEXT_LOGIN_FORM")

    # Both share the same root cause
    assert f1.root_cause_id == "RC-CLEARTEXT-LOGIN-FORM"
    assert f2.root_cause_id == "RC-CLEARTEXT-LOGIN-FORM"
    assert f1.root_cause_title == "Insecure Cleartext Transmission of Login Credentials"
    assert f2.root_cause_title == "Insecure Cleartext Transmission of Login Credentials"

    # Distinguish primary from supporting observation
    assert f1.is_primary is True
    assert f2.is_primary is False

    # Correlated finding IDs link each other
    assert f2.finding_id in f1.correlated_finding_ids
    assert f1.finding_id in f2.correlated_finding_ids


def test_endpoint_404_rejection_for_exposure_and_headers() -> None:
    """
    Scenario 2: Verify endpoints returning 404 are not reported as confirmed vulnerable resources.
    Missing security headers, sensitive file exposure, and CORS probes on 404 must be suppressed,
    while legitimate 401, 403, and 200 responses are preserved.
    """
    headers_analyzer = SecurityHeadersAnalyzer()
    sensitive_analyzer = SensitiveFilesAnalyzer()

    # 1. Test 404 response on headers analyzer
    resp_404 = GuardedResponse(
        url="http://127.0.0.1:3000/ftp/package.json.bak",
        status_code=404,
        method="GET",
        headers={"content-type": "text/html"},
        text="<html><body>404 Not Found</body></html>",
    )
    findings_404 = headers_analyzer.analyze(resp_404)
    assert findings_404 == [], "404 endpoint must not generate missing security header findings"

    # 2. Test 404 response on sensitive files verification
    git_defn = {
        "path": "/.git/HEAD",
        "rule_id": "SENSITIVE_GIT_EXPOSED",
        "content_regex": r"^ref:\s+refs/",
        "disallow_html": True,
    }
    is_vuln_404, snippet_404 = sensitive_analyzer.verify_response_signature(git_defn, resp_404)
    assert is_vuln_404 is False, "404 endpoint must never be classified as exposed sensitive file"

    # 3. Test legitimate 401 and 403 responses ARE preserved
    resp_401 = GuardedResponse(
        url="http://127.0.0.1:3000/admin",
        status_code=401,
        method="GET",
        headers={"content-type": "text/html"},
        text="<html><body>401 Unauthorized</body></html>",
    )
    findings_401 = headers_analyzer.analyze(resp_401)
    assert len(findings_401) > 0, (
        "401 Unauthorized endpoints should be analyzed for missing security headers"
    )

    resp_403 = GuardedResponse(
        url="http://127.0.0.1:3000/private",
        status_code=403,
        method="GET",
        headers={"content-type": "text/html"},
        text="<html><body>403 Forbidden</body></html>",
    )
    findings_403 = headers_analyzer.analyze(resp_403)
    assert len(findings_403) > 0, (
        "403 Forbidden endpoints should be analyzed for missing security headers"
    )

    # 4. Test FindingCorrelator filters 404 endpoints out of affected URLs
    raw_mixed = [
        RawFinding(
            rule_id="SEC_HDR_NO_CSP",
            title="Missing CSP",
            description="Missing CSP",
            category="Security Headers",
            severity=Severity.LOW,
            confidence=Confidence.CONFIRMED,
            affected_url="http://127.0.0.1:3000/page1",
            evidence="CSP absent",
            detection_method="Passive",
            reproduction_steps="GET /page1",
            impact="XSS",
            remediation="Add CSP",
            response_status=200,
        ),
        RawFinding(
            rule_id="SEC_HDR_NO_CSP",
            title="Missing CSP",
            description="Missing CSP",
            category="Security Headers",
            severity=Severity.LOW,
            confidence=Confidence.CONFIRMED,
            affected_url="http://127.0.0.1:3000/ftp/package.json.bak",
            evidence="CSP absent on 404",
            detection_method="Passive",
            reproduction_steps="GET /ftp/package.json.bak",
            impact="XSS",
            remediation="Add CSP",
            response_status=404,
        ),
    ]
    correlator_res = FindingCorrelator.correlate(
        "eng-test-2",
        raw_mixed,
        endpoint_status_map={
            "http://127.0.0.1:3000/page1": 200,
            "http://127.0.0.1:3000/ftp/package.json.bak": 404,
        },
    )
    assert len(correlator_res) == 1
    assert "http://127.0.0.1:3000/page1" in correlator_res[0].affected_urls
    assert "http://127.0.0.1:3000/ftp/package.json.bak" not in correlator_res[0].affected_urls


def test_localhost_http_local_lab_environment_aware_severity() -> None:
    """
    Scenario 3: Localhost HTTP in local lab mode.
    TRANS_CLEARTEXT_HTTP severity must be adjusted to Low with local-lab context,
    explaining that loopback traffic cannot be passively sniffed across the Internet.
    """
    raw_findings = [
        RawFinding(
            rule_id="TRANS_CLEARTEXT_HTTP",
            title="Cleartext HTTP Communication Detected",
            description="The application served endpoints over unencrypted cleartext HTTP.",
            category="Cryptography & Transport",
            severity=Severity.HIGH,
            confidence=Confidence.CONFIRMED,
            affected_url="http://127.0.0.1:3000/",
            evidence="Cleartext HTTP scheme on http://127.0.0.1:3000/",
            detection_method="URL scheme inspection",
            reproduction_steps="GET http://127.0.0.1:3000/",
            impact="Eavesdropping on network transit",
            remediation="Configure HTTPS",
            response_status=200,
        )
    ]

    findings = FindingCorrelator.correlate(
        "eng-test-3",
        raw_findings,
        environment="local-lab",
        target_hostname="127.0.0.1",
    )

    assert len(findings) == 1
    f = findings[0]
    assert f.severity == Severity.LOW, (
        "Local lab loopback cleartext HTTP must be adjusted to Low severity"
    )
    assert f.environmental_context == "local-lab"
    assert "Local Lab Environment" in f.title
    assert "loopback" in f.description.lower()
    assert "cannot be passively intercepted across public" in f.impact.lower()


def test_production_http_target_retains_high_severity() -> None:
    """
    Scenario 4: Production HTTP target retaining High severity.
    On an external, production target, TRANS_CLEARTEXT_HTTP must remain Severity.HIGH.
    """
    raw_findings = [
        RawFinding(
            rule_id="TRANS_CLEARTEXT_HTTP",
            title="Cleartext HTTP Communication Detected",
            description="The application served endpoints over unencrypted cleartext HTTP.",
            category="Cryptography & Transport",
            severity=Severity.HIGH,
            confidence=Confidence.CONFIRMED,
            affected_url="http://api.production-target.com/user",
            evidence="Cleartext scheme on http://api.production-target.com/user",
            detection_method="URL scheme inspection",
            reproduction_steps="GET http://api.production-target.com/user",
            impact="Eavesdropping on public network transit",
            remediation="Configure HTTPS",
            response_status=200,
        )
    ]

    findings = FindingCorrelator.correlate(
        "eng-test-4",
        raw_findings,
        environment="production",
        target_hostname="api.production-target.com",
    )

    assert len(findings) == 1
    f = findings[0]
    assert f.severity == Severity.HIGH, "Production cleartext HTTP must remain High severity"
    assert f.environmental_context == "production"


def test_preference_cookie_downgraded_confidence_and_severity() -> None:
    """
    Scenario 5: Preference cookie (e.g. language=en) without HttpOnly.
    Must be differentiated from session cookies, downgraded to Informational,
    and must not claim session hijacking or account takeover.
    """
    assert classify_cookie_purpose("language") == "preference"
    assert classify_cookie_purpose("lang") == "preference"
    assert classify_cookie_purpose("theme") == "preference"

    analyzer = CookieSecurityAnalyzer()
    resp = GuardedResponse(
        url="http://127.0.0.1:3000/rest/admin/application-version",
        status_code=200,
        method="GET",
        headers={"set-cookie": "language=en; Path=/; Domain=localhost"},
        text="{}",
    )
    raw_findings = analyzer.analyze(resp)

    httponly_finding = next(
        (f for f in raw_findings if f.rule_id == "COOKIE_MISSING_HTTPONLY"), None
    )
    assert httponly_finding is not None
    assert httponly_finding.severity == Severity.INFORMATIONAL, (
        "Preference cookie missing HttpOnly must be Informational"
    )
    assert httponly_finding.confidence == Confidence.INFORMATIONAL, (
        "Preference cookie confidence must be Informational"
    )
    assert "Preference Cookie" in httponly_finding.title
    assert "account takeover" not in httponly_finding.impact.lower()
    assert "session hijacking" not in httponly_finding.impact.lower()


def test_authentication_cookie_retains_appropriate_severity() -> None:
    """
    Scenario 6: Authentication/session cookie (e.g. connect.sid) missing HttpOnly/Secure.
    Must be identified as session_auth, retaining appropriate severity and confirmed confidence.
    """
    assert classify_cookie_purpose("connect.sid") == "session_auth"
    assert classify_cookie_purpose("sessionid") == "session_auth"
    assert classify_cookie_purpose("jwt") == "session_auth"

    analyzer = CookieSecurityAnalyzer()
    resp = GuardedResponse(
        url="https://app.target.com/login",
        status_code=200,
        method="POST",
        headers={"set-cookie": "connect.sid=s%3Aabc123; Path=/; SameSite=Lax"},
        text="{}",
    )
    raw_findings = analyzer.analyze(resp)

    # 1. Secure missing on HTTPS
    sec_finding = next((f for f in raw_findings if f.rule_id == "COOKIE_MISSING_SECURE"), None)
    assert sec_finding is not None
    assert sec_finding.severity == Severity.MEDIUM
    assert sec_finding.confidence == Confidence.CONFIRMED

    # 2. HttpOnly missing on session cookie
    httponly_finding = next(
        (f for f in raw_findings if f.rule_id == "COOKIE_MISSING_HTTPONLY"), None
    )
    assert httponly_finding is not None
    assert httponly_finding.confidence == Confidence.CONFIRMED
    assert "session" in httponly_finding.title.lower()
    assert (
        "account takeover" in httponly_finding.impact.lower()
        or "session" in httponly_finding.impact.lower()
    )


def test_wildcard_cors_with_credentials_browser_rejection() -> None:
    """
    Scenario 7: Wildcard CORS with credentials (Access-Control-Allow-Origin: * and Access-Control-Allow-Credentials: true).
    Must evaluate headers together, explain browser rejection, and avoid false claims of credential theft.
    """

    class MockCorsClient:
        def options(self, url: str, headers: dict | None = None) -> GuardedResponse:
            _ = headers
            return GuardedResponse(
                url=url,
                status_code=200,
                method="OPTIONS",
                headers={
                    "access-control-allow-origin": "*",
                    "access-control-allow-credentials": "true",
                },
                text="",
            )

    cors_analyzer = CorsPolicyAnalyzer(client=MockCorsClient())  # type: ignore[arg-type]
    resp = GuardedResponse(
        url="http://127.0.0.1:3000/api/Challenges",
        status_code=200,
        method="GET",
        headers={},
        text="",
    )
    findings = cors_analyzer.analyze(resp)
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "CORS_WILDCARD_WITH_CREDENTIALS"
    assert "Conflicting CORS Policy" in f.title
    assert "reject this combination" in f.description.lower()
    assert "block" in f.impact.lower()
    assert "direct credential theft" not in f.impact.lower()
    assert "preventing" in f.impact.lower() or "block" in f.impact.lower()


def test_finding_counts_and_pdf_markdown_consistency() -> None:
    """
    Scenario 8: Consistency of finding counts, severity breakdowns, and root causes
    between Finding objects, PDF report generator, and Markdown report generator.
    """
    t_def = TargetDefinition(
        raw_target="http://127.0.0.1:3000",
        normalized_url="http://127.0.0.1:3000/",
        scheme="http",
        hostname="127.0.0.1",
        port=3000,
        path="/",
        allow_subdomains=False,
        allow_private_network=True,
        allowed_ports=[3000],
        environment="local-lab",
    )
    auth = AuthorizationRecord(
        record_id="auth-test-1",
        engagement_id="eng-1",
        analyst_name="Test Analyst",
        target_summary="http://127.0.0.1:3000/",
        acknowledged_at=datetime.now(UTC),
        assertion_text="Authorized defensive test",
    )
    engagement = Engagement(
        engagement_id="eng-1",
        name="Local Lab Assessment",
        description="Defensive assessment",
        created_at=datetime.now(UTC),
        status="Completed",
        is_authorized=True,
        target_definition=t_def,
        authorization=auth,
    )

    findings = [
        Finding(
            finding_id="BP-001",
            engagement_id="eng-1",
            rule_id="FORM_PASSWORD_OVER_HTTP",
            title="Password Form Over HTTP",
            description="Cleartext password form",
            category="Transmission Security",
            severity=Severity.HIGH,
            confidence=Confidence.CONFIRMED,
            affected_urls=["http://127.0.0.1:3000/login"],
            detection_method="Passive inspection",
            reproduction_steps="GET /login",
            impact="Exposure",
            remediation="HTTPS",
            root_cause_id="RC-CLEARTEXT-LOGIN-FORM",
            root_cause_title="Insecure Cleartext Transmission of Login Credentials",
            is_primary=True,
            correlated_finding_ids=["BP-002"],
        ),
        Finding(
            finding_id="BP-002",
            engagement_id="eng-1",
            rule_id="AUTH_CLEARTEXT_LOGIN_FORM",
            title="Login Form Served Over Insecure Cleartext HTTP",
            description="Cleartext login form",
            category="Authentication Flaw",
            severity=Severity.HIGH,
            confidence=Confidence.CONFIRMED,
            affected_urls=["http://127.0.0.1:3000/login"],
            detection_method="Passive inspection",
            reproduction_steps="GET /login",
            impact="Exposure",
            remediation="HTTPS",
            root_cause_id="RC-CLEARTEXT-LOGIN-FORM",
            root_cause_title="Insecure Cleartext Transmission of Login Credentials",
            is_primary=False,
            correlated_finding_ids=["BP-001"],
        ),
        Finding(
            finding_id="BP-003",
            engagement_id="eng-1",
            rule_id="TRANS_CLEARTEXT_HTTP",
            title="Cleartext HTTP Detected (Local Lab)",
            description="Local loopback cleartext",
            category="Cryptography & Transport",
            severity=Severity.LOW,
            confidence=Confidence.CONFIRMED,
            affected_urls=["http://127.0.0.1:3000/"],
            detection_method="Passive",
            reproduction_steps="GET /",
            impact="Local only",
            remediation="HTTPS",
            root_cause_id="RC-CLEARTEXT-TRANSPORT",
            root_cause_title="Unencrypted Cleartext HTTP Transport",
            is_primary=True,
            environmental_context="local-lab",
        ),
    ]

    report_data = ReportData(
        engagement=engagement,
        endpoints=[],
        checks=[],
        findings=findings,
    )

    # 1. Verify Markdown report contains consistent counts
    md_output = generate_markdown_report(report_data)
    assert "**Total Findings** | **3**" in md_output
    assert "**High** | 2" in md_output
    assert "**Low** | 1" in md_output
    assert "correlated into **2** unique security root cause(s)" in md_output
    assert "2 primary vulnerability record(s)" in md_output
    assert "1 correlated supporting observation(s)" in md_output
    assert "Environmental Context (Local Lab)" in md_output

    # 2. Verify PDF report compiles cleanly and generates valid non-empty byte stream
    pdf_bytes = generate_pdf_report(report_data)
    assert len(pdf_bytes) > 1000
    assert pdf_bytes.startswith(b"%PDF-")


def test_evidence_redaction_and_response_status_persistence() -> None:
    """
    Scenario 9: Evidence redaction and response status provenance persistence in SQLite.
    Confirms that sensitive tokens are redacted, and response_status, method,
    root_cause_id, and is_primary persist and round-trip through the database.
    """
    raw_snippet = "Set-Cookie: session=secret_token_12345; Password=SuperSecret123!; Authorization: Bearer abcde.fghij.klmno"
    sanitized = sanitize_text_snippet(raw_snippet)
    assert "SuperSecret123!" not in sanitized, "Passwords must be redacted from evidence snippets"
    assert "abcde.fghij.klmno" not in sanitized, (
        "Bearer tokens must be redacted from evidence snippets"
    )

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = os.path.join(tmp_dir, "test.db")
        db = Database(tmp_path)
        db.init_schema()
        repo = Repository(db)

        # Seed engagement
        t_def = TargetDefinition(
            raw_target="http://127.0.0.1:3000",
            normalized_url="http://127.0.0.1:3000/",
            scheme="http",
            hostname="127.0.0.1",
            port=3000,
            path="/",
            allow_subdomains=False,
            allow_private_network=True,
            allowed_ports=[3000],
            environment="local-lab",
        )
        eng = Engagement(
            engagement_id="eng-evidence-test",
            name="Evidence Provenance Test",
            description="Testing evidence persistence",
            created_at=datetime.now(UTC),
            status="Completed",
            is_authorized=True,
            target_definition=t_def,
            authorization=None,
        )
        repo.save_engagement(eng)

        finding = Finding(
            finding_id="BP-EVID-001",
            engagement_id="eng-evidence-test",
            rule_id="TRANS_CLEARTEXT_HTTP",
            title="Cleartext HTTP Detected",
            description="Observed over cleartext",
            category="Cryptography & Transport",
            severity=Severity.LOW,
            confidence=Confidence.CONFIRMED,
            affected_urls=["http://127.0.0.1:3000/api/Challenges"],
            evidence_items=[
                EvidenceItem(
                    url="http://127.0.0.1:3000/api/Challenges",
                    snippet=sanitized,
                    response_status=200,
                    method="GET",
                    headers_snippet="Server: Express",
                )
            ],
            detection_method="Passive inspection",
            reproduction_steps="GET /api/Challenges",
            impact="Observed",
            remediation="Enforce TLS",
            root_cause_id="RC-CLEARTEXT-TRANSPORT",
            root_cause_title="Unencrypted Cleartext HTTP Transport",
            is_primary=True,
            correlated_finding_ids=[],
            environmental_context="local-lab",
        )

        repo.save_findings([finding])

        # Retrieve and verify round-trip
        retrieved = repo.get_finding("BP-EVID-001")
        assert retrieved is not None
        assert retrieved.root_cause_id == "RC-CLEARTEXT-TRANSPORT"
        assert retrieved.root_cause_title == "Unencrypted Cleartext HTTP Transport"
        assert retrieved.is_primary is True
        assert retrieved.environmental_context == "local-lab"
        assert len(retrieved.evidence_items) == 1

        ev = retrieved.evidence_items[0]
        assert ev.response_status == 200, (
            "Response status must be preserved in SQLite evidence record"
        )
        assert ev.method == "GET", "HTTP method must be preserved in SQLite evidence record"
        assert "SuperSecret123!" not in ev.snippet, "Stored snippet must remain redacted"
        db.close()
