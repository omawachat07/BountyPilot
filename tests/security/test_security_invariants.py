"""Security invariant verification tests proving defensive constraints and boundaries (M9)."""

import httpx
import pytest

from bountypilot.core.config import NetworkLimits
from bountypilot.core.enums import Severity
from bountypilot.core.exceptions import (
    DNSRebindingError,
    OutOfScopeError,
    ProhibitedMethodError,
    ProhibitedPortError,
    RequestBudgetExceededError,
    SSRFProtectionError,
)
from bountypilot.engagements.models import Engagement
from bountypilot.findings.models import EvidenceItem, Finding
from bountypilot.network.client import GuardedHttpClient
from bountypilot.network.rate_limiter import RateLimiter
from bountypilot.reporting.html_reporter import generate_html_report
from bountypilot.reporting.models import ReportData
from bountypilot.scope.guard import ScopeGuard
from bountypilot.scope.resolver import MockDNSResolver


def test_invariant_out_of_scope_destinations_never_reach_network() -> None:
    """Invariant 1: No out-of-scope destination ever receives an HTTP request."""
    network_touched = False

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal network_touched
        network_touched = True
        return httpx.Response(200)

    mock_dns = MockDNSResolver({"authorized.local": ["93.184.216.34"]})
    scope = ScopeGuard(target_url="https://authorized.local", dns_resolver=mock_dns)

    with GuardedHttpClient(
        scope_guard=scope,
        rate_limiter=RateLimiter(enabled=False),
        transport=httpx.MockTransport(handler),
    ) as client:
        # Off-scope domain
        with pytest.raises(OutOfScopeError):
            client.get("https://unauthorized-domain.com")
        assert not network_touched

        # Off-scope port
        with pytest.raises((ProhibitedPortError, OutOfScopeError)):
            client.get("https://authorized.local:22")
        assert not network_touched


def test_invariant_redirects_cannot_escape_scope() -> None:
    """Invariant 2: Redirects to off-scope hosts or metadata are blocked at every hop."""

    def handler(request: httpx.Request) -> httpx.Response:
        url_str = str(request.url)
        if url_str == "https://authorized.local/escape":
            return httpx.Response(302, headers={"Location": "https://external.org/data"})
        elif url_str == "https://authorized.local/metadata_leak":
            return httpx.Response(
                302, headers={"Location": "http://169.254.169.254/latest/meta-data/"}
            )
        return httpx.Response(200)

    mock_dns = MockDNSResolver({"authorized.local": ["93.184.216.34"]})
    scope = ScopeGuard(target_url="https://authorized.local", dns_resolver=mock_dns)

    with GuardedHttpClient(
        scope_guard=scope,
        rate_limiter=RateLimiter(enabled=False),
        transport=httpx.MockTransport(handler),
    ) as client:
        with pytest.raises(OutOfScopeError):
            client.get("https://authorized.local/escape")

        with pytest.raises(SSRFProtectionError):
            client.get("https://authorized.local/metadata_leak")


def test_invariant_cloud_metadata_and_forbidden_ranges_unconditionally_rejected() -> None:
    """Invariant 3: Cloud metadata (169.254.169.254, metadata.google.internal) is unconditionally rejected."""
    mock_dns = MockDNSResolver()
    mock_dns.set_host("meta.target", ["169.254.169.254"])

    # Even if private lab opt-in is enabled, metadata MUST be blocked!
    scope = ScopeGuard(
        target_url="http://meta.target",
        allow_private_network=True,
        dns_resolver=mock_dns,
    )
    with pytest.raises(SSRFProtectionError):
        scope.assert_in_scope("http://meta.target/latest")

    # Metadata hostname blocked
    scope_gcp = ScopeGuard(target_url="http://metadata.google.internal", allow_private_network=True)
    with pytest.raises(SSRFProtectionError):
        scope_gcp.assert_in_scope("http://metadata.google.internal/computeMetadata/v1/")


def test_invariant_dns_rebinding_handled_fail_closed() -> None:
    """Invariant 4: DNS resolution changes or rebinds trigger immediate termination."""
    mock_dns = MockDNSResolver()
    mock_dns.set_host("dynamic.target", ["93.184.216.34"])

    scope = ScopeGuard(target_url="https://dynamic.target", dns_resolver=mock_dns)
    assert scope.validate_url("https://dynamic.target").is_allowed

    # Rebind to different address
    mock_dns.set_host("dynamic.target", ["93.184.216.35"])
    with pytest.raises(DNSRebindingError):
        scope.assert_in_scope("https://dynamic.target/next")


def test_invariant_request_budget_cannot_be_bypassed() -> None:
    """Invariant 5: Request budget is strictly enforced and cannot be exceeded."""

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="ok")

    mock_dns = MockDNSResolver({"authorized.local": ["93.184.216.34"]})
    scope = ScopeGuard(target_url="https://authorized.local", dns_resolver=mock_dns)
    limits = NetworkLimits(max_requests_per_engagement=3)

    with GuardedHttpClient(
        scope_guard=scope,
        limits=limits,
        rate_limiter=RateLimiter(enabled=False),
        transport=httpx.MockTransport(handler),
    ) as client:
        client.get("https://authorized.local/1")
        client.get("https://authorized.local/2")
        client.get("https://authorized.local/3")
        with pytest.raises(RequestBudgetExceededError):
            client.get("https://authorized.local/4")


def test_invariant_prohibited_methods_strictly_blocked() -> None:
    """Invariant 6: State-changing methods (POST, PUT, DELETE, TRACE, PATCH) cannot be transmitted."""
    mock_dns = MockDNSResolver({"authorized.local": ["93.184.216.34"]})
    scope = ScopeGuard(target_url="https://authorized.local", dns_resolver=mock_dns)

    with GuardedHttpClient(
        scope_guard=scope,
        rate_limiter=RateLimiter(enabled=False),
        transport=httpx.MockTransport(lambda _r: httpx.Response(200)),
    ) as client:
        for bad_verb in ["POST", "PUT", "DELETE", "PATCH", "TRACE", "CONNECT"]:
            with pytest.raises(ProhibitedMethodError):
                client.request(bad_verb, "https://authorized.local/action")


def test_invariant_secret_redaction_in_evidence_and_reports() -> None:
    """Invariant 7: Raw credentials, session tokens, and secrets are redacted."""
    secret_raw = "super_secret_session_token_xyz987"
    cookie_header = f"sessionid={secret_raw}; Path=/; HttpOnly"

    from bountypilot.evidence.redactor import redact_cookie_string, redact_headers

    redacted_cookie = redact_cookie_string(cookie_header)
    assert secret_raw not in redacted_cookie
    assert "sessionid=[REDACTED]" in redacted_cookie

    headers = {
        "Set-Cookie": cookie_header,
        "Authorization": f"Bearer {secret_raw}",
        "X-Api-Key": secret_raw,
    }
    redacted_hdrs = redact_headers(headers)
    assert secret_raw not in str(redacted_hdrs)
    assert redacted_hdrs["Authorization"] == "[REDACTED]"
    assert redacted_hdrs["X-Api-Key"] == "[REDACTED]"


def test_invariant_html_report_escaping_defense() -> None:
    """Invariant 8: All dynamic content in HTML reports is HTML-escaped to prevent Stored XSS."""
    malicious_inputs = [
        "<script>alert(document.cookie)</script>",
        '"><img src=x onerror=alert(1)>',
        "<svg onload=alert(1)>",
    ]

    for payload in malicious_inputs:
        from bountypilot.core.models import TargetDefinition

        t = TargetDefinition(
            raw_target=f"https://target.local/{payload}",
            normalized_url=f"https://target.local/{payload}",
            scheme="https",
            hostname="target.local",
            port=443,
        )
        eng = Engagement(name=f"Engagement {payload}", target_definition=t)
        ev = EvidenceItem(url="https://target.local", snippet=payload)
        f = Finding(
            finding_id="BP-XSS-1",
            engagement_id=eng.engagement_id,
            rule_id="RULE_XSS",
            title=f"Finding with {payload}",
            description=payload,
            category="Test",
            severity=Severity.LOW,
            confidence=pytest.importorskip("bountypilot.core.enums").Confidence.CONFIRMED,
            affected_urls=[f"https://target.local/{payload}"],
            evidence_items=[ev],
            detection_method="Test",
            reproduction_steps=payload,
            impact=payload,
            remediation=payload,
        )
        report_data = ReportData(engagement=eng, findings=[f])
        html_doc = generate_html_report(report_data)

        # Invariant: none of the malicious tags can exist raw
        assert "<script" not in html_doc
        assert "<img" not in html_doc
        assert "<svg" not in html_doc
