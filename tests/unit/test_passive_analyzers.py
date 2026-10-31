"""Unit tests for passive security analyzers (M4)."""

from bountypilot.analyzers.cache import CacheBehaviorAnalyzer
from bountypilot.analyzers.cookies import CookieSecurityAnalyzer
from bountypilot.analyzers.directory_listing import DirectoryListingAnalyzer
from bountypilot.analyzers.disclosure import InformationDisclosureAnalyzer
from bountypilot.analyzers.forms import HtmlFormAnalyzer
from bountypilot.analyzers.headers import SecurityHeadersAnalyzer
from bountypilot.analyzers.mixed_content import MixedContentAnalyzer
from bountypilot.analyzers.tls import TlsHttpsAnalyzer
from bountypilot.core.enums import Confidence, Severity
from bountypilot.network.response import GuardedResponse


def make_response(
    url: str,
    status_code: int = 200,
    headers: dict[str, str] | None = None,
    text: str = "",
    content_type: str = "text/html",
) -> GuardedResponse:
    """Helper to construct GuardedResponse for analyzer testing."""
    return GuardedResponse(
        url=url,
        status_code=status_code,
        method="GET",
        headers=headers or {},
        text=text,
        content_type=content_type,
        byte_size=len(text.encode("utf-8")),
        response_time_ms=50.0,
    )


def test_security_headers_analyzer_missing_and_present() -> None:
    """Verify missing headers generate findings, and hardened responses pass."""
    analyzer = SecurityHeadersAnalyzer()

    # Response missing all security headers
    insecure_resp = make_response(
        url="https://app.example.com/login",
        headers={"Server": "nginx"},
    )
    findings = analyzer.analyze(insecure_resp)
    rule_ids = [f.rule_id for f in findings]

    assert "SEC_HDR_NO_CSP" in rule_ids
    assert "SEC_HDR_NO_HSTS" in rule_ids
    assert "SEC_HDR_NO_XCTO" in rule_ids
    assert "SEC_HDR_NO_CLICKJACKING_DEFENSE" in rule_ids
    assert "SEC_HDR_NO_REFERRER_POLICY" in rule_ids

    # Hardened response
    hardened_resp = make_response(
        url="https://app.example.com/login",
        headers={
            "Content-Security-Policy": "default-src 'self'",
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
        },
    )
    assert analyzer.analyze(hardened_resp) == []


def test_cookie_security_analyzer() -> None:
    """Verify cookie security attributes and secret value redaction."""
    analyzer = CookieSecurityAnalyzer()

    # Insecure cookie
    insecure_resp = make_response(
        url="https://app.example.com/auth",
        headers={"set-cookie": "sessionid=secret_token_12345; Path=/"},
    )
    findings = analyzer.analyze(insecure_resp)
    rule_ids = [f.rule_id for f in findings]

    assert "COOKIE_MISSING_SECURE" in rule_ids
    assert "COOKIE_MISSING_HTTPONLY" in rule_ids
    assert "COOKIE_INSECURE_SAMESITE" in rule_ids

    # Verify that secret token is redacted in all findings evidence
    for f in findings:
        assert "secret_token_12345" not in f.evidence
        assert "sessionid=[REDACTED]" in f.evidence

    # Properly secured cookie
    secure_resp = make_response(
        url="https://app.example.com/auth",
        headers={"set-cookie": "sessionid=token; Path=/; Secure; HttpOnly; SameSite=Strict"},
    )
    assert analyzer.analyze(secure_resp) == []


def test_tls_analyzer() -> None:
    """Verify cleartext HTTP detection vs secure HTTPS."""
    analyzer = TlsHttpsAnalyzer()

    resp_http = make_response(url="http://app.example.com/home")
    findings_http = analyzer.analyze(resp_http)
    assert len(findings_http) == 1
    assert findings_http[0].rule_id == "TRANS_CLEARTEXT_HTTP"
    assert findings_http[0].severity == Severity.HIGH

    resp_https = make_response(url="https://app.example.com/home")
    assert analyzer.analyze(resp_https) == []


def test_mixed_content_analyzer() -> None:
    """Verify mixed content detection on HTTPS pages."""
    analyzer = MixedContentAnalyzer()

    # HTTPS page with insecure script and image
    mixed_html = """
    <html>
      <head>
        <script src="http://insecure-cdn.com/analytics.js"></script>
        <link rel="stylesheet" href="https://secure-cdn.com/style.css">
      </head>
      <body>
        <img src="http://insecure-media.com/logo.png">
      </body>
    </html>
    """
    resp_mixed = make_response(url="https://app.example.com", text=mixed_html)
    findings = analyzer.analyze(resp_mixed)
    assert len(findings) == 1
    assert findings[0].rule_id == "MIXED_CONTENT_DETECTED"
    assert findings[0].severity == Severity.MEDIUM  # Active mixed content (script)
    assert "http://insecure-cdn.com/analytics.js" in findings[0].evidence

    # Plain HTTP page should not trigger mixed content findings
    resp_plain_http = make_response(url="http://app.example.com", text=mixed_html)
    assert analyzer.analyze(resp_plain_http) == []


def test_cache_behavior_analyzer() -> None:
    """Verify caching directives on sensitive endpoints."""
    analyzer = CacheBehaviorAnalyzer()

    # Sensitive path without no-store
    resp_admin = make_response(
        url="https://app.example.com/admin/users",
        headers={"Cache-Control": "max-age=3600, public"},
    )
    findings = analyzer.analyze(resp_admin)
    assert len(findings) == 1
    assert findings[0].rule_id == "CACHE_SENSITIVE_ENDPOINT"
    assert findings[0].confidence == Confidence.MEDIUM

    # Properly configured cache-control
    resp_safe = make_response(
        url="https://app.example.com/admin/users",
        headers={"Cache-Control": "no-store, no-cache, private"},
    )
    assert analyzer.analyze(resp_safe) == []


def test_html_form_analyzer() -> None:
    """Verify insecure form action, password over HTTP, and missing CSRF token."""
    analyzer = HtmlFormAnalyzer()

    # Insecure action to HTTP
    form_insecure_action = """
    <form action="http://insecure.example.com/submit" method="POST">
      <input type="text" name="data">
      <input type="hidden" name="csrf_token" value="xyz">
    </form>
    """
    resp_action = make_response(url="https://app.example.com", text=form_insecure_action)
    findings_action = analyzer.analyze(resp_action)
    assert any(f.rule_id == "FORM_INSECURE_ACTION_HTTP" for f in findings_action)

    # Password field on cleartext HTTP page
    form_password = """
    <form action="/login" method="POST">
      <input type="text" name="username">
      <input type="password" name="password">
      <input type="hidden" name="_csrf" value="123">
    </form>
    """
    resp_pwd = make_response(url="http://app.example.com/login", text=form_password)
    findings_pwd = analyzer.analyze(resp_pwd)
    assert any(f.rule_id == "FORM_PASSWORD_OVER_HTTP" for f in findings_pwd)

    # State-changing POST form without anti-CSRF token
    form_no_csrf = """
    <form action="/account/update" method="POST">
      <input type="text" name="email">
      <button type="submit">Update</button>
    </form>
    """
    resp_no_csrf = make_response(url="https://app.example.com/settings", text=form_no_csrf)
    findings_csrf = analyzer.analyze(resp_no_csrf)
    csrf_finding = next(f for f in findings_csrf if f.rule_id == "FORM_MISSING_APPARENT_CSRF")
    assert csrf_finding.confidence == Confidence.MANUAL_VERIFICATION
    assert csrf_finding.severity == Severity.LOW


def test_information_disclosure_analyzer() -> None:
    """Verify banner and version disclosure detection."""
    analyzer = InformationDisclosureAnalyzer()

    # Specific version disclosed
    resp_ver = make_response(
        url="https://app.example.com",
        headers={
            "Server": "Apache/2.4.52 (Ubuntu)",
            "X-Powered-By": "PHP/8.1.2",
        },
    )
    findings_ver = analyzer.analyze(resp_ver)
    assert len(findings_ver) == 1
    assert findings_ver[0].rule_id == "INFO_VERSION_DISCLOSURE"
    assert "Apache/2.4.52" in findings_ver[0].evidence

    # Generic banner disclosed
    resp_banner = make_response(
        url="https://app.example.com",
        headers={"Server": "cloudflare"},
    )
    findings_banner = analyzer.analyze(resp_banner)
    assert len(findings_banner) == 1
    assert findings_banner[0].rule_id == "INFO_BANNER_DISCLOSURE"


def test_directory_listing_analyzer() -> None:
    """Verify directory listing pattern detection."""
    analyzer = DirectoryListingAnalyzer()

    listing_html = """
    <!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN">
    <html>
      <head>
        <title>Index of /backups</title>
      </head>
      <body>
        <h1>Index of /backups</h1>
        <table>
          <tr><th>Name</th><th>Last modified</th><th>Size</th></tr>
          <tr><td><a href="/">Parent Directory</a></td><td></td><td>-</td></tr>
          <tr><td><a href="dump.sql">dump.sql</a></td><td>2024-01-01</td><td>1.2M</td></tr>
        </table>
      </body>
    </html>
    """
    resp_listing = make_response(url="https://app.example.com/backups/", text=listing_html)
    findings = analyzer.analyze(resp_listing)
    assert len(findings) == 1
    assert findings[0].rule_id == "DIR_LISTING_ENABLED"
    assert findings[0].severity == Severity.MEDIUM

    # Normal page
    normal_html = (
        "<html><head><title>Welcome</title></head><body><h1>Welcome to our app</h1></body></html>"
    )
    resp_normal = make_response(url="https://app.example.com", text=normal_html)
    assert analyzer.analyze(resp_normal) == []
