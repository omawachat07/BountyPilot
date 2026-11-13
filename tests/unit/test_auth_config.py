"""Unit tests for AuthConfigAnalyzer (Phase 3)."""

from bountypilot.analyzers.auth_config import AuthConfigAnalyzer
from bountypilot.core.enums import Confidence, Severity
from bountypilot.network.response import GuardedResponse


def _make_response(
    url: str,
    text: str,
    content_type: str = "text/html",
    status_code: int = 200,
    headers: dict[str, str] | None = None,
) -> GuardedResponse:
    hdr = {"content-type": content_type}
    if headers:
        hdr.update(headers)
    return GuardedResponse(
        url=url,
        status_code=status_code,
        method="GET",
        headers=hdr,
        text=text,
        content_type=content_type,
        byte_size=len(text.encode("utf-8")),
        response_time_ms=10.0,
    )


def test_basic_auth_cleartext_flagged() -> None:
    analyzer = AuthConfigAnalyzer()
    resp = _make_response(
        url="http://insecure.local/admin",
        status_code=401,
        headers={"www-authenticate": 'Basic realm="Restricted Area"'},
        text="401 Unauthorized",
        content_type="text/plain",
    )
    findings = analyzer.analyze(resp)
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "AUTH_BASIC_OVER_CLEARTEXT"
    assert f.severity == Severity.HIGH
    assert f.confidence == Confidence.CONFIRMED
    assert f.owasp_category == "A02:2021-Cryptographic Failures"
    assert f.wstg_id == "WSTG-CRYP-03"


def test_basic_auth_https_not_flagged() -> None:
    analyzer = AuthConfigAnalyzer()
    resp = _make_response(
        url="https://secure.local/admin",
        status_code=401,
        headers={"www-authenticate": 'Basic realm="Restricted Area"'},
        text="401 Unauthorized",
        content_type="text/plain",
    )
    findings = analyzer.analyze(resp)
    # Basic auth over HTTPS is standard/secure transport
    assert len(findings) == 0


def test_sensitive_credentials_in_url() -> None:
    analyzer = AuthConfigAnalyzer()
    resp = _make_response(
        url="https://secure.local/login?password=mysecretpassword123&user=admin",
        status_code=200,
        text="<html>Welcome</html>",
    )
    findings = analyzer.analyze(resp)
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "AUTH_CREDENTIALS_IN_URL"
    assert f.severity == Severity.MEDIUM
    assert f.cwe_id == "CWE-598"
    assert "password" in f.title.lower()
    assert "[REDACTED]" in f.evidence


def test_cleartext_login_form() -> None:
    analyzer = AuthConfigAnalyzer()
    resp = _make_response(
        url="http://insecure.local/login",
        status_code=200,
        text="""
        <html><body>
            <form action="/login" method="post">
                <input type="text" name="username">
                <input type="password" name="password">
                <button type="submit">Log in</button>
            </form>
        </body></html>
        """,
    )
    findings = analyzer.analyze(resp)
    assert any(f.rule_id == "AUTH_CLEARTEXT_LOGIN_FORM" for f in findings)
    f = next(f for f in findings if f.rule_id == "AUTH_CLEARTEXT_LOGIN_FORM")
    assert f.severity == Severity.HIGH
    assert f.owasp_category == "A02:2021-Cryptographic Failures"
