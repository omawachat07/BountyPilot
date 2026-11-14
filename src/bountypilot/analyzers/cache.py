"""Analyzer evaluating caching headers on potentially sensitive endpoints."""

from bountypilot.analyzers.base import BaseAnalyzer, RawFinding
from bountypilot.core.enums import Confidence, Severity
from bountypilot.crawler.models import EndpointRecord
from bountypilot.network.response import GuardedResponse

SENSITIVE_PATH_KEYWORDS = {
    "login",
    "signin",
    "account",
    "profile",
    "auth",
    "admin",
    "session",
    "user",
    "dashboard",
    "payment",
    "billing",
    "token",
}


class CacheBehaviorAnalyzer(BaseAnalyzer):
    """Inspects caching directives on potentially sensitive endpoints."""

    @property
    def analyzer_id(self) -> str:
        return "passive.cache"

    @property
    def name(self) -> str:
        return "Cache Directive Analyzer"

    def analyze(
        self,
        response: GuardedResponse,
        _endpoint: EndpointRecord | None = None,
    ) -> list[RawFinding]:
        findings: list[RawFinding] = []

        # 404/410 responses do not represent sensitive user views
        if response.status_code in (404, 410):
            return findings

        headers_lower = {k.lower(): v for k, v in response.headers.items()}
        cache_control = headers_lower.get("cache-control", "").lower()
        has_set_cookie = "set-cookie" in headers_lower

        url_path = response.url.lower()
        is_sensitive_path = any(kw in url_path for kw in SENSITIVE_PATH_KEYWORDS)

        # Flag if endpoint is sensitive or sets a session cookie but allows public caching or omits no-store
        if (is_sensitive_path or has_set_cookie) and (
            "public" in cache_control
            or ("no-store" not in cache_control and "private" not in cache_control)
        ):
            findings.append(
                RawFinding(
                    rule_id="CACHE_SENSITIVE_ENDPOINT",
                    title="Potentially Sensitive Response Lacks Restrictive Cache-Control",
                    description=(
                        "The response was served from a sensitive path or set a cookie, but does not explicitly "
                        "prevent client or intermediary proxy caching via 'Cache-Control: no-store'. "
                        "Shared web caches could store responses containing private user data."
                    ),
                    category="Information Disclosure",
                    severity=Severity.LOW,
                    confidence=Confidence.MEDIUM,
                    affected_url=response.url,
                    evidence=f"Observed Cache-Control: '{cache_control or 'None'}' on HTTP {response.status_code}. Has Set-Cookie: {has_set_cookie}.",
                    detection_method="Passive inspection of Cache-Control header on sensitive endpoints.",
                    reproduction_steps=f"Inspect Cache-Control headers on GET {response.url}.",
                    impact="Cached responses on shared computers or proxies may expose sensitive user information.",
                    remediation="Configure 'Cache-Control: no-store, no-cache, must-revalidate, private' on all authenticated and sensitive endpoints.",
                    cwe_id="CWE-524",
                    heuristic_score=3.0,
                    manual_review_notes=(
                        "BountyPilot performs unauthenticated assessments in this version. "
                        "Manual review is advised to verify if authenticated sessions emit sensitive user data."
                    ),
                    response_status=response.status_code,
                    method=response.method,
                )
            )

        return findings
