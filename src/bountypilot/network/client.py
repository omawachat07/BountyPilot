"""Guarded HTTP client enforcing safe methods, strict scope validation, rate bounds, and redaction."""

import time
from typing import Any

import httpx

from bountypilot.core.config import NetworkLimits
from bountypilot.core.enums import PermittedMethod
from bountypilot.core.exceptions import (
    ConnectionFailedError,
    MaxRedirectsExceededError,
    OutOfScopeError,
    ProhibitedMethodError,
    ResponseTooLargeError,
    SSRFProtectionError,
    TLSValidationError,
)
from bountypilot.evidence.redactor import redact_headers
from bountypilot.network.budget import RequestBudget
from bountypilot.network.rate_limiter import RateLimiter
from bountypilot.network.response import GuardedResponse
from bountypilot.scope.guard import ScopeGuard


class GuardedHttpClient:
    """
    Controlled HTTP client for authorized defensive assessment.

    No request can be issued without prior ScopeGuard approval.
    """

    def __init__(
        self,
        scope_guard: ScopeGuard,
        limits: NetworkLimits | None = None,
        budget: RequestBudget | None = None,
        rate_limiter: RateLimiter | None = None,
        user_agent: str = "BountyPilot/0.1.0 (Defensive Assessment)",
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.scope_guard = scope_guard
        self.limits = limits or NetworkLimits()
        self.budget = budget or RequestBudget(self.limits.max_requests_per_engagement)
        self.rate_limiter = rate_limiter or RateLimiter(self.limits.requests_per_second)
        self.user_agent = user_agent

        # Build internal httpx client with strict safety boundaries
        # trust_env=False prevents proxy bypasses
        timeout = httpx.Timeout(
            connect=self.limits.connection_timeout_seconds,
            read=self.limits.read_timeout_seconds,
            write=5.0,
            pool=5.0,
        )
        self._client = httpx.Client(
            transport=transport,
            verify=self.limits.verify_tls,
            trust_env=False,  # Prohibit ambient proxy bypass
            follow_redirects=False,  # Manual redirect validation at every hop
            timeout=timeout,
            headers={"User-Agent": self.user_agent},
        )

    def close(self) -> None:
        """Close underlying client resources."""
        self._client.close()

    def __enter__(self) -> "GuardedHttpClient":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def request(
        self,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        follow_redirects: bool = True,
    ) -> GuardedResponse:
        """
        Execute a safe HTTP request with pre-flight scope validation and manual redirect guards.

        Only GET, HEAD, and OPTIONS methods are permitted.
        """
        method_upper = method.strip().upper()
        if method_upper not in (
            PermittedMethod.GET.value,
            PermittedMethod.HEAD.value,
            PermittedMethod.OPTIONS.value,
        ):
            raise ProhibitedMethodError(
                f"HTTP method '{method}' is prohibited. Only GET, HEAD, and OPTIONS are permitted."
            )

        current_url = url
        redirect_history: list[str] = []
        hop_count = 0

        while True:
            # 1. Scope validation before ANY network activity
            self.scope_guard.assert_in_scope(current_url)

            # 2. Check and consume request budget
            self.budget.consume(1)

            # 3. Rate limiting throttle
            self.rate_limiter.acquire()

            req_headers = headers.copy() if headers else {}
            if "User-Agent" not in req_headers:
                req_headers["User-Agent"] = self.user_agent

            start_time = time.monotonic()
            try:
                # Perform streaming request to bound maximum response size
                with self._client.stream(
                    method=method_upper,
                    url=current_url,
                    headers=req_headers,
                ) as resp:
                    elapsed_ms = (time.monotonic() - start_time) * 1000.0

                    # Check Content-Length header if present
                    cl_header = resp.headers.get("content-length")
                    if (
                        cl_header
                        and cl_header.isdigit()
                        and int(cl_header) > self.limits.max_response_bytes
                    ):
                        raise ResponseTooLargeError(
                            f"Response Content-Length ({cl_header} bytes) exceeds limit "
                            f"of {self.limits.max_response_bytes} bytes."
                        )

                    # Stream chunks up to byte limit
                    chunks: list[bytes] = []
                    total_bytes = 0
                    for chunk in resp.iter_bytes():
                        total_bytes += len(chunk)
                        if total_bytes > self.limits.max_response_bytes:
                            raise ResponseTooLargeError(
                                f"Response body exceeded size limit of {self.limits.max_response_bytes} bytes."
                            )
                        chunks.append(chunk)

                    raw_body = b"".join(chunks)
                    # Decode text safely
                    text = raw_body.decode(resp.encoding or "utf-8", errors="replace")

                    # Extract metadata and redact sensitive headers
                    raw_resp_headers = dict(resp.headers)
                    sanitized_headers = redact_headers(raw_resp_headers)
                    content_type = resp.headers.get("content-type", "").lower()

                    redirect_loc = resp.headers.get("location")
                    is_redirect_status = resp.status_code in (301, 302, 303, 307, 308)

                    if follow_redirects and is_redirect_status and redirect_loc:
                        hop_count += 1
                        if hop_count > self.limits.max_redirects:
                            raise MaxRedirectsExceededError(
                                f"Redirect hop limit ({self.limits.max_redirects}) exceeded."
                            )

                        redirect_decision = self.scope_guard.validate_redirect(
                            current_url, redirect_loc
                        )
                        if not redirect_decision.is_allowed:
                            if (
                                "SSRF" in redirect_decision.reason
                                or "cloud metadata" in redirect_decision.reason
                            ):
                                raise SSRFProtectionError(redirect_decision.reason)
                            raise OutOfScopeError(redirect_decision.reason)

                        assert redirect_decision.normalized_url is not None
                        redirect_history.append(current_url)
                        current_url = redirect_decision.normalized_url.url
                        continue

                    return GuardedResponse(
                        url=current_url,
                        status_code=resp.status_code,
                        method=method_upper,
                        headers=sanitized_headers,
                        text=text,
                        content_type=content_type,
                        byte_size=total_bytes,
                        response_time_ms=elapsed_ms,
                        content=raw_body,
                        history=redirect_history,
                        redirect_target=redirect_loc,
                    )

            except (httpx.ConnectTimeout, httpx.ReadTimeout, httpx.WriteTimeout) as exc:
                raise ConnectionFailedError(f"Request to '{current_url}' timed out: {exc}") from exc
            except (httpx.ConnectError, httpx.ProtocolError) as exc:
                err_msg = str(exc).lower()
                if "certificate" in err_msg or "ssl" in err_msg or "tls" in err_msg:
                    raise TLSValidationError(
                        f"TLS verification failed for '{current_url}': {exc}"
                    ) from exc
                raise ConnectionFailedError(f"Connection to '{current_url}' failed: {exc}") from exc
            except httpx.HTTPError as exc:
                raise ConnectionFailedError(
                    f"HTTP error connecting to '{current_url}': {exc}"
                ) from exc

    def get(self, url: str, headers: dict[str, str] | None = None) -> GuardedResponse:
        """Execute guarded GET request."""
        return self.request(PermittedMethod.GET.value, url, headers=headers)

    def head(self, url: str, headers: dict[str, str] | None = None) -> GuardedResponse:
        """Execute guarded HEAD request."""
        return self.request(PermittedMethod.HEAD.value, url, headers=headers)

    def options(self, url: str, headers: dict[str, str] | None = None) -> GuardedResponse:
        """Execute guarded OPTIONS request."""
        return self.request(PermittedMethod.OPTIONS.value, url, headers=headers)
