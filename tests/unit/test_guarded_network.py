"""Unit and security invariant tests for the guarded HTTP engine (M2)."""

import httpx
import pytest

from bountypilot.core.config import NetworkLimits
from bountypilot.core.exceptions import (
    ConnectionFailedError,
    MaxRedirectsExceededError,
    OutOfScopeError,
    ProhibitedMethodError,
    RequestBudgetExceededError,
    ResponseTooLargeError,
    ScopeError,
    TLSValidationError,
)
from bountypilot.network.budget import RequestBudget
from bountypilot.network.client import GuardedHttpClient
from bountypilot.network.rate_limiter import RateLimiter
from bountypilot.scope.guard import ScopeGuard
from bountypilot.scope.resolver import MockDNSResolver


@pytest.fixture
def test_scope() -> ScopeGuard:
    mock_dns = MockDNSResolver(
        {
            "app.example.com": ["93.184.216.34"],
            "other.example.com": ["93.184.216.35"],
        }
    )
    return ScopeGuard(
        target_url="https://app.example.com",
        dns_resolver=mock_dns,
    )


def test_permitted_methods_success(test_scope: ScopeGuard) -> None:
    """Verify GET, HEAD, and OPTIONS requests succeed with mock transport."""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            status_code=200,
            text=f"Handled {request.method}",
            headers={"Content-Type": "text/plain"},
        )

    transport = httpx.MockTransport(handler)
    limits = NetworkLimits(max_requests_per_engagement=10)
    rate_limiter = RateLimiter(enabled=False)

    with GuardedHttpClient(
        scope_guard=test_scope,
        limits=limits,
        rate_limiter=rate_limiter,
        transport=transport,
    ) as client:
        # GET
        resp_get = client.get("https://app.example.com/api")
        assert resp_get.status_code == 200
        assert resp_get.method == "GET"
        assert resp_get.text == "Handled GET"

        # HEAD
        resp_head = client.head("https://app.example.com/api")
        assert resp_head.status_code == 200
        assert resp_head.method == "HEAD"

        # OPTIONS
        resp_opt = client.options("https://app.example.com/api")
        assert resp_opt.status_code == 200
        assert resp_opt.method == "OPTIONS"


def test_prohibited_methods_rejected(test_scope: ScopeGuard) -> None:
    """Verify that POST, PUT, DELETE, TRACE, and PATCH are strictly rejected."""
    transport = httpx.MockTransport(lambda _req: httpx.Response(200))
    rate_limiter = RateLimiter(enabled=False)

    with GuardedHttpClient(
        scope_guard=test_scope,
        rate_limiter=rate_limiter,
        transport=transport,
    ) as client:
        for bad_method in ["POST", "PUT", "DELETE", "TRACE", "PATCH", "CONNECT"]:
            with pytest.raises(ProhibitedMethodError, match="is prohibited"):
                client.request(bad_method, "https://app.example.com/data")


def test_out_of_scope_request_blocked_before_network(test_scope: ScopeGuard) -> None:
    """Verify out-of-scope URL is rejected before sending any network request."""
    network_called = False

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal network_called
        network_called = True
        return httpx.Response(200)

    transport = httpx.MockTransport(handler)
    with GuardedHttpClient(
        scope_guard=test_scope,
        rate_limiter=RateLimiter(enabled=False),
        transport=transport,
    ) as client:
        with pytest.raises(OutOfScopeError):
            client.get("https://evil.com/hack")

        assert not network_called, "Out-of-scope URL triggered network activity!"


def test_request_budget_enforcement(test_scope: ScopeGuard) -> None:
    """Verify that exceeding the request budget halts network activity."""
    transport = httpx.MockTransport(lambda _req: httpx.Response(200, text="ok"))
    budget = RequestBudget(max_requests=2)

    with GuardedHttpClient(
        scope_guard=test_scope,
        budget=budget,
        rate_limiter=RateLimiter(enabled=False),
        transport=transport,
    ) as client:
        # Request 1
        client.get("https://app.example.com/1")
        assert budget.remaining == 1

        # Request 2
        client.get("https://app.example.com/2")
        assert budget.remaining == 0
        assert budget.is_exhausted

        # Request 3: must raise RequestBudgetExceededError
        with pytest.raises(RequestBudgetExceededError):
            client.get("https://app.example.com/3")


def test_oversized_response_rejected(test_scope: ScopeGuard) -> None:
    """Verify responses exceeding max_response_bytes are aborted."""
    limits = NetworkLimits(max_response_bytes=1024)  # 1 KB limit

    # Case 1: Oversized via Content-Length header
    def handler_cl(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Content-Length": "2048"}, text="A" * 2048)

    with (
        GuardedHttpClient(
            scope_guard=test_scope,
            limits=limits,
            rate_limiter=RateLimiter(enabled=False),
            transport=httpx.MockTransport(handler_cl),
        ) as client,
        pytest.raises(ResponseTooLargeError),
    ):
        client.get("https://app.example.com/large")

    # Case 2: Oversized via streaming body without Content-Length
    def handler_stream(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"B" * 2048)

    with (
        GuardedHttpClient(
            scope_guard=test_scope,
            limits=limits,
            rate_limiter=RateLimiter(enabled=False),
            transport=httpx.MockTransport(handler_stream),
        ) as client,
        pytest.raises(ResponseTooLargeError),
    ):
        client.get("https://app.example.com/large-stream")


def test_safe_redirect_chain_and_limits(test_scope: ScopeGuard) -> None:
    """Verify safe in-scope redirects and enforcement of max_redirects."""

    def handler(request: httpx.Request) -> httpx.Response:
        url_str = str(request.url)
        if url_str == "https://app.example.com/start":
            return httpx.Response(302, headers={"Location": "/step1"})
        elif url_str == "https://app.example.com/step1":
            return httpx.Response(302, headers={"Location": "/step2"})
        elif url_str == "https://app.example.com/step2":
            return httpx.Response(200, text="Final Landing Page")
        return httpx.Response(404)

    limits = NetworkLimits(max_redirects=3)
    with GuardedHttpClient(
        scope_guard=test_scope,
        limits=limits,
        rate_limiter=RateLimiter(enabled=False),
        transport=httpx.MockTransport(handler),
    ) as client:
        resp = client.get("https://app.example.com/start")
        assert resp.status_code == 200
        assert resp.text == "Final Landing Page"
        assert len(resp.history) == 2
        assert resp.history == [
            "https://app.example.com/start",
            "https://app.example.com/step1",
        ]


def test_redirect_to_out_of_scope_host_blocked(test_scope: ScopeGuard) -> None:
    """Verify redirect to an out-of-scope host is blocked."""

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "https://evil.com/leak"})

    with (
        GuardedHttpClient(
            scope_guard=test_scope,
            rate_limiter=RateLimiter(enabled=False),
            transport=httpx.MockTransport(handler),
        ) as client,
        pytest.raises(ScopeError),
    ):
        client.get("https://app.example.com/trap")


def test_redirect_loop_and_limit_exceeded(test_scope: ScopeGuard) -> None:
    """Verify redirect loop raises MaxRedirectsExceededError."""

    def handler(request: httpx.Request) -> httpx.Response:
        url_str = str(request.url)
        if "loop1" in url_str:
            return httpx.Response(302, headers={"Location": "/loop2"})
        return httpx.Response(302, headers={"Location": "/loop1"})

    limits = NetworkLimits(max_redirects=2)
    with (
        GuardedHttpClient(
            scope_guard=test_scope,
            limits=limits,
            rate_limiter=RateLimiter(enabled=False),
            transport=httpx.MockTransport(handler),
        ) as client,
        pytest.raises(MaxRedirectsExceededError),
    ):
        client.get("https://app.example.com/loop1")


def test_sensitive_header_and_cookie_redaction(test_scope: ScopeGuard) -> None:
    """Verify sensitive cookies and authorization headers are redacted in GuardedResponse."""

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            text="Secure Portal",
            headers={
                "set-cookie": "sessionid=supersecret123; Path=/; HttpOnly; Secure",
                "x-api-key": "my-secret-key-123",
                "server": "TestServer/1.0",
            },
        )

    with GuardedHttpClient(
        scope_guard=test_scope,
        rate_limiter=RateLimiter(enabled=False),
        transport=httpx.MockTransport(handler),
    ) as client:
        resp = client.get("https://app.example.com/login")
        # Ensure session value is redacted but security attributes preserved
        set_cookie = resp.headers.get("set-cookie") or resp.headers.get("Set-Cookie", "")
        assert "supersecret123" not in set_cookie
        assert "sessionid=[REDACTED]" in set_cookie
        assert "HttpOnly" in set_cookie
        assert "Secure" in set_cookie

        # Ensure API key is redacted
        api_key = resp.headers.get("x-api-key") or resp.headers.get("X-Api-Key", "")
        assert api_key == "[REDACTED]"

        # Ensure benign headers remain intact
        server = resp.headers.get("server") or resp.headers.get("Server", "")
        assert server == "TestServer/1.0"


def test_tls_and_connection_error_classification(test_scope: ScopeGuard) -> None:
    """Verify safe classification of TLS and timeout errors."""

    def timeout_handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("Socket timed out")

    with (
        GuardedHttpClient(
            scope_guard=test_scope,
            rate_limiter=RateLimiter(enabled=False),
            transport=httpx.MockTransport(timeout_handler),
        ) as client,
        pytest.raises(ConnectionFailedError, match="timed out"),
    ):
        client.get("https://app.example.com/timeout")

    def ssl_error_handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed")

    with (
        GuardedHttpClient(
            scope_guard=test_scope,
            rate_limiter=RateLimiter(enabled=False),
            transport=httpx.MockTransport(ssl_error_handler),
        ) as client,
        pytest.raises(TLSValidationError, match="TLS verification failed"),
    ):
        client.get("https://app.example.com/bad-cert")
