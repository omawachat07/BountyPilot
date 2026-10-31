"""Unit and safety invariant tests for safe active checks and orchestrator (M5)."""

import httpx

from bountypilot.analyzers.base import BaseAnalyzer, RawFinding
from bountypilot.analyzers.cors import CorsPolicyAnalyzer
from bountypilot.analyzers.methods import HttpMethodsAnalyzer
from bountypilot.analyzers.orchestrator import AnalysisOrchestrator
from bountypilot.analyzers.upgrade import HttpUpgradeAnalyzer
from bountypilot.core.enums import CheckStatus, Severity
from bountypilot.crawler.models import EndpointRecord
from bountypilot.network.client import GuardedHttpClient
from bountypilot.network.rate_limiter import RateLimiter
from bountypilot.network.response import GuardedResponse
from bountypilot.scope.guard import ScopeGuard
from bountypilot.scope.resolver import MockDNSResolver


def make_ep_and_resp(url: str) -> tuple[EndpointRecord, GuardedResponse]:
    """Helper to construct paired EndpointRecord and GuardedResponse."""
    ep = EndpointRecord(
        url=url,
        method="GET",
        status_code=200,
        content_type="text/html",
        byte_size=100,
        response_time_ms=10.0,
    )
    resp = GuardedResponse(
        url=url,
        status_code=200,
        method="GET",
        headers={"Content-Type": "text/html"},
        text="<html><body>Sample</body></html>",
        content_type="text/html",
        byte_size=100,
        response_time_ms=10.0,
    )
    return ep, resp


def test_cors_origin_reflection_with_credentials() -> None:
    """Verify CORS analyzer flags reflected sentinel origin with credentials."""

    def handler(request: httpx.Request) -> httpx.Response:
        origin = request.headers.get("origin")
        if origin == "https://bountypilot.sentinel.local":
            return httpx.Response(
                200,
                headers={
                    "Access-Control-Allow-Origin": origin,
                    "Access-Control-Allow-Credentials": "true",
                },
            )
        return httpx.Response(200)

    mock_dns = MockDNSResolver({"app.example.com": ["93.184.216.34"]})
    scope = ScopeGuard(target_url="https://app.example.com", dns_resolver=mock_dns)

    with GuardedHttpClient(
        scope_guard=scope,
        rate_limiter=RateLimiter(enabled=False),
        transport=httpx.MockTransport(handler),
    ) as client:
        analyzer = CorsPolicyAnalyzer(client=client)
        ep, resp = make_ep_and_resp("https://app.example.com/api/data")
        findings = analyzer.analyze(resp, ep)

        assert len(findings) == 1
        assert findings[0].rule_id == "CORS_ORIGIN_REFLECTION_WITH_CREDENTIALS"
        assert findings[0].severity == Severity.HIGH
        assert "Access-Control-Allow-Credentials" in findings[0].evidence


def test_cors_anonymous_reflection_and_null() -> None:
    """Verify CORS anonymous reflection and null origin handling."""

    # Anonymous reflection
    def handler_anon(request: httpx.Request) -> httpx.Response:
        origin = request.headers.get("origin", "")
        return httpx.Response(
            200,
            headers={"Access-Control-Allow-Origin": origin},
        )

    mock_dns = MockDNSResolver({"app.example.com": ["93.184.216.34"]})
    scope = ScopeGuard(target_url="https://app.example.com", dns_resolver=mock_dns)

    with GuardedHttpClient(
        scope_guard=scope,
        rate_limiter=RateLimiter(enabled=False),
        transport=httpx.MockTransport(handler_anon),
    ) as client:
        analyzer = CorsPolicyAnalyzer(client=client)
        ep, resp = make_ep_and_resp("https://app.example.com/feed")
        findings = analyzer.analyze(resp, ep)
        assert len(findings) == 1
        assert findings[0].rule_id == "CORS_ORIGIN_REFLECTION_ANONYMOUS"
        assert findings[0].severity == Severity.LOW

    # Null origin
    def handler_null(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Access-Control-Allow-Origin": "null"},
        )

    with GuardedHttpClient(
        scope_guard=scope,
        rate_limiter=RateLimiter(enabled=False),
        transport=httpx.MockTransport(handler_null),
    ) as client:
        analyzer_null = CorsPolicyAnalyzer(client=client)
        findings_null = analyzer_null.analyze(resp, ep)
        assert len(findings_null) == 1
        assert findings_null[0].rule_id == "CORS_NULL_ORIGIN_ALLOWED"


def test_http_methods_analyzer_advertised_trace_and_put() -> None:
    """Verify methods analyzer flags advertised TRACE and PUT without sending them."""
    transmitted_methods: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        transmitted_methods.append(request.method)
        return httpx.Response(
            200,
            headers={"Allow": "GET, HEAD, OPTIONS, TRACE, PUT"},
        )

    mock_dns = MockDNSResolver({"app.example.com": ["93.184.216.34"]})
    scope = ScopeGuard(target_url="https://app.example.com", dns_resolver=mock_dns)

    with GuardedHttpClient(
        scope_guard=scope,
        rate_limiter=RateLimiter(enabled=False),
        transport=httpx.MockTransport(handler),
    ) as client:
        analyzer = HttpMethodsAnalyzer(client=client)
        ep, resp = make_ep_and_resp("https://app.example.com/api/test")
        findings = analyzer.analyze(resp, ep)

        # Confirm findings for TRACE and PUT
        rule_ids = [f.rule_id for f in findings]
        assert "HTTP_METHOD_TRACE_ADVERTISED" in rule_ids
        assert "HTTP_STATE_CHANGING_METHODS_ADVERTISED" in rule_ids

        # Invariant proof: Analyzer ONLY sent OPTIONS, NEVER sent TRACE or PUT!
        assert transmitted_methods == ["OPTIONS"]
        assert "TRACE" not in transmitted_methods
        assert "PUT" not in transmitted_methods


def test_http_upgrade_analyzer() -> None:
    """Verify detection of missing HTTP-to-HTTPS redirect."""

    def handler(request: httpx.Request) -> httpx.Response:
        url_str = str(request.url)
        if url_str.startswith("http://"):
            # Plain HTTP does NOT redirect
            return httpx.Response(200, text="Plain HTTP Content")
        return httpx.Response(200, text="HTTPS Content")

    mock_dns = MockDNSResolver({"app.example.com": ["93.184.216.34"]})
    scope = ScopeGuard(
        target_url="https://app.example.com",
        allowed_ports=[80, 443],
        dns_resolver=mock_dns,
    )

    with GuardedHttpClient(
        scope_guard=scope,
        rate_limiter=RateLimiter(enabled=False),
        transport=httpx.MockTransport(handler),
    ) as client:
        analyzer = HttpUpgradeAnalyzer(client=client)
        ep, resp = make_ep_and_resp("https://app.example.com/page")
        findings = analyzer.analyze(resp, ep)
        assert len(findings) == 1
        assert findings[0].rule_id == "HTTP_NO_HTTPS_UPGRADE"
        assert findings[0].severity == Severity.MEDIUM


def test_orchestrator_execution_and_isolation() -> None:
    """Verify orchestrator runs registered checks with per-check exception isolation."""

    class FlakyAnalyzer(BaseAnalyzer):
        @property
        def analyzer_id(self) -> str:
            return "test.flaky"

        @property
        def name(self) -> str:
            return "Flaky Test Analyzer"

        def analyze(
            self, _response: GuardedResponse, _endpoint: EndpointRecord | None = None
        ) -> list[RawFinding]:
            raise RuntimeError("Unexpected analyzer crash!")

    orchestrator = AnalysisOrchestrator.create_default()
    orchestrator.register(FlakyAnalyzer())

    ep, resp = make_ep_and_resp("https://app.example.com/test")
    endpoints = [ep]
    responses = {ep.url: resp}

    result = orchestrator.run_assessment(
        engagement_id="eng-test-1",
        endpoints=endpoints,
        responses=responses,
    )

    assert result.total_endpoints == 1
    assert result.total_checks_executed > 1

    # Verify that FlakyAnalyzer failure was isolated
    flaky_check = next(c for c in result.checks if c.analyzer_id == "test.flaky")
    assert flaky_check.status == CheckStatus.INCOMPLETE
    assert "Unexpected analyzer crash!" in (flaky_check.error_message or "")

    # Verify other checks executed and produced valid CheckStatus
    statuses = {c.status for c in result.checks}
    assert CheckStatus.INCOMPLETE in statuses
    assert CheckStatus.PASSED in statuses or CheckStatus.FAILED in statuses


def test_invariant_only_safe_methods_transmitted() -> None:
    """Security Invariant: Prove that all active checks strictly transmit only safe methods."""
    all_methods_used: set[str] = set()

    def tracking_handler(request: httpx.Request) -> httpx.Response:
        all_methods_used.add(request.method)
        return httpx.Response(200, headers={"Content-Type": "text/html"})

    mock_dns = MockDNSResolver({"app.example.com": ["93.184.216.34"]})
    scope = ScopeGuard(
        target_url="https://app.example.com", allowed_ports=[80, 443], dns_resolver=mock_dns
    )

    with GuardedHttpClient(
        scope_guard=scope,
        rate_limiter=RateLimiter(enabled=False),
        transport=httpx.MockTransport(tracking_handler),
    ) as client:
        orchestrator = AnalysisOrchestrator.create_default(client=client)
        ep, resp = make_ep_and_resp("https://app.example.com/portal")
        orchestrator.run_assessment(
            engagement_id="eng-inv-1",
            endpoints=[ep],
            responses={ep.url: resp},
        )

        # Ensure transmitted methods are strictly within safe set
        assert all_methods_used.issubset({"GET", "HEAD", "OPTIONS"})
        assert "POST" not in all_methods_used
        assert "PUT" not in all_methods_used
        assert "DELETE" not in all_methods_used
        assert "TRACE" not in all_methods_used
