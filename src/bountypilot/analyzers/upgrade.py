"""Analyzer verifying automatic HTTP to HTTPS redirect upgrade."""

from bountypilot.analyzers.base import BaseAnalyzer, RawFinding
from bountypilot.core.enums import Confidence, Severity
from bountypilot.crawler.models import EndpointRecord
from bountypilot.network.client import GuardedHttpClient
from bountypilot.network.response import GuardedResponse


class HttpUpgradeAnalyzer(BaseAnalyzer):
    """Verifies that cleartext HTTP requests automatically upgrade to secure HTTPS."""

    def __init__(self, client: GuardedHttpClient | None = None) -> None:
        self.client = client

    @property
    def analyzer_id(self) -> str:
        return "active.http_upgrade"

    @property
    def name(self) -> str:
        return "HTTP Upgrade & Redirection Analyzer"

    def analyze(
        self,
        response: GuardedResponse,
        _endpoint: EndpointRecord | None = None,
    ) -> list[RawFinding]:
        findings: list[RawFinding] = []
        if not self.client or not response.url.startswith("https://"):
            return findings

        # Derive plain HTTP equivalent
        http_candidate = "http://" + response.url[len("https://") :]

        try:
            # Query HTTP candidate with follow_redirects=False to check immediate 301/302 upgrade
            http_resp = self.client.request(
                "GET",
                http_candidate,
                follow_redirects=False,
            )
        except Exception:
            # If port 80 is closed, out of scope, or connection refused, no cleartext service is active
            return findings

        is_redirect = http_resp.is_redirect
        redirect_target = (http_resp.redirect_target or "").lower()

        # If HTTP returns 200 or does not redirect to HTTPS
        if not (is_redirect and redirect_target.startswith("https://")):
            findings.append(
                RawFinding(
                    rule_id="HTTP_NO_HTTPS_UPGRADE",
                    title="Cleartext HTTP Does Not Automatically Upgrade to HTTPS",
                    description=(
                        f"Accessing the endpoint over cleartext HTTP ({http_candidate}) did not return an "
                        "automatic redirect to HTTPS. Users accessing this URL directly remain on an insecure "
                        "cleartext channel."
                    ),
                    category="Cryptography & Transport",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    affected_url=http_candidate,
                    evidence=f"Status: {http_resp.status_code}, Location: '{http_resp.redirect_target or 'None'}'.",
                    detection_method="GET request to HTTP equivalent with follow_redirects=False.",
                    reproduction_steps=f"Send GET to {http_candidate} and verify redirect to HTTPS.",
                    impact="Users accessing cleartext HTTP links can be intercepted via SSL-stripping.",
                    remediation="Configure the web server to immediately return a 301 Permanent Redirect to the HTTPS URL.",
                    cwe_id="CWE-319",
                    heuristic_score=5.0,
                    response_status=http_resp.status_code,
                    method=http_resp.method,
                )
            )

        return findings
