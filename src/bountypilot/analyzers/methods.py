"""Analyzer inspecting advertised HTTP methods via safe OPTIONS requests."""

from bountypilot.analyzers.base import BaseAnalyzer, RawFinding
from bountypilot.core.enums import Confidence, Severity
from bountypilot.crawler.models import EndpointRecord
from bountypilot.network.client import GuardedHttpClient
from bountypilot.network.response import GuardedResponse


class HttpMethodsAnalyzer(BaseAnalyzer):
    """
    Passively and non-destructively inspects advertised HTTP methods via OPTIONS.

    Does NOT send prohibited methods (e.g. TRACE, PUT, DELETE).
    """

    def __init__(self, client: GuardedHttpClient | None = None) -> None:
        self.client = client

    @property
    def analyzer_id(self) -> str:
        return "active.methods"

    @property
    def name(self) -> str:
        return "HTTP Methods Analyzer (OPTIONS-based)"

    def analyze(
        self,
        response: GuardedResponse,
        _endpoint: EndpointRecord | None = None,
    ) -> list[RawFinding]:
        findings: list[RawFinding] = []

        if response.status_code in (404, 410):
            return findings

        # Check if the initial response already contained an Allow header
        allow_header = response.headers.get("allow") or response.headers.get("Allow")

        # If not present in initial response and client is available, issue safe OPTIONS
        if not allow_header and self.client:
            try:
                opt_resp = self.client.options(response.url)
                allow_header = opt_resp.headers.get("allow") or opt_resp.headers.get("Allow")
                if not allow_header:
                    allow_header = opt_resp.headers.get("access-control-allow-methods")
            except Exception:
                return findings

        if not allow_header:
            return findings

        methods = {m.strip().upper() for m in allow_header.split(",") if m.strip()}

        # 1. TRACE method advertised
        if "TRACE" in methods:
            findings.append(
                RawFinding(
                    rule_id="HTTP_METHOD_TRACE_ADVERTISED",
                    title="HTTP TRACE Method Advertised by Server",
                    description=(
                        "The server's Allow header advertises support for the HTTP TRACE method. "
                        "TRACE echoes client requests back in the response body. If enabled, adversaries "
                        "can leverage Cross-Site Tracing (XST) to steal HttpOnly cookies and credentials."
                    ),
                    category="HTTP Configuration",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    affected_url=response.url,
                    evidence=f"Advertised methods in Allow header: {', '.join(sorted(methods))}",
                    detection_method="OPTIONS request inspecting the 'Allow' response header.",
                    reproduction_steps=f"Send OPTIONS request to {response.url} and observe 'Allow: TRACE'.",
                    impact="Potential Cross-Site Tracing (XST) exploitation exposing HttpOnly session tokens.",
                    remediation="Disable HTTP TRACE/TRACK method support in web server configuration (e.g. 'TraceEnable off' in Apache).",
                    cwe_id="CWE-200",
                    heuristic_score=5.5,
                    manual_review_notes="BountyPilot observes advertised methods and does not send prohibited TRACE requests.",
                    response_status=response.status_code,
                    method=response.method,
                )
            )

        # 2. State-changing methods (PUT, DELETE) advertised
        dangerous_verbs = methods.intersection({"PUT", "DELETE"})
        if dangerous_verbs:
            findings.append(
                RawFinding(
                    rule_id="HTTP_STATE_CHANGING_METHODS_ADVERTISED",
                    title="Potentially Sensitive HTTP Methods (PUT/DELETE) Advertised",
                    description=(
                        f"The server advertises support for state-changing HTTP methods: {', '.join(sorted(dangerous_verbs))}. "
                        "If these endpoints do not enforce strict authorization, unauthorized resource creation "
                        "or deletion could occur."
                    ),
                    category="HTTP Configuration",
                    severity=Severity.LOW,
                    confidence=Confidence.CONFIRMED,
                    affected_url=response.url,
                    evidence=f"Advertised methods: {', '.join(sorted(methods))}",
                    detection_method="OPTIONS request inspecting the 'Allow' response header.",
                    reproduction_steps=f"Send OPTIONS request to {response.url}.",
                    impact="If unauthenticated, could permit unauthorized file upload or deletion.",
                    remediation="Restrict permitted HTTP verbs to GET, POST, and HEAD unless specific API endpoints require PUT/DELETE with authentication.",
                    cwe_id="CWE-650",
                    heuristic_score=3.0,
                    manual_review_notes="BountyPilot does not issue PUT or DELETE requests to test functionality.",
                    response_status=response.status_code,
                    method=response.method,
                )
            )

        return findings
