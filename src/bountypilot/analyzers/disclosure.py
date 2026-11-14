"""Analyzer detecting server banners and technology version disclosure."""

import re

from bountypilot.analyzers.base import BaseAnalyzer, RawFinding
from bountypilot.core.enums import Confidence, Severity
from bountypilot.crawler.models import EndpointRecord
from bountypilot.network.response import GuardedResponse

DISCLOSURE_HEADERS = [
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-runtime",
    "x-version",
]

VERSION_REGEX = re.compile(r"\b\d+\.\d+(\.\d+)?\b")


class InformationDisclosureAnalyzer(BaseAnalyzer):
    """Detects server banner and backend technology disclosures in HTTP headers."""

    @property
    def analyzer_id(self) -> str:
        return "passive.disclosure"

    @property
    def name(self) -> str:
        return "Technology & Version Disclosure Analyzer"

    def analyze(
        self,
        response: GuardedResponse,
        _endpoint: EndpointRecord | None = None,
    ) -> list[RawFinding]:
        findings: list[RawFinding] = []
        headers_lower = {k.lower(): v for k, v in response.headers.items()}

        disclosed: list[str] = []
        detailed_versions: list[str] = []

        for hdr in DISCLOSURE_HEADERS:
            val = headers_lower.get(hdr)
            if val:
                disclosed.append(f"{hdr}: {val}")
                if VERSION_REGEX.search(val):
                    detailed_versions.append(f"{hdr}: {val}")

        if detailed_versions:
            findings.append(
                RawFinding(
                    rule_id="INFO_VERSION_DISCLOSURE",
                    title="Specific Software Version Disclosed in HTTP Headers",
                    description=(
                        "The web server exposes specific software version numbers in response headers. "
                        "Detailed version numbers assist adversaries in mapping vulnerabilities specific "
                        "to that software release."
                    ),
                    category="Information Disclosure",
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.CONFIRMED,
                    affected_url=response.url,
                    evidence=f"Disclosed version headers: {', '.join(detailed_versions)}",
                    detection_method="Passive inspection of HTTP header values for version patterns.",
                    reproduction_steps=f"Inspect response headers on GET {response.url}.",
                    impact="Assists attackers in targeting known CVEs for the specific version installed.",
                    remediation="Configure the web server or application framework to suppress or generalize version banners.",
                    cwe_id="CWE-200",
                    heuristic_score=1.5,
                    response_status=response.status_code,
                    method=response.method,
                )
            )
        elif disclosed:
            findings.append(
                RawFinding(
                    rule_id="INFO_BANNER_DISCLOSURE",
                    title="Server Technology Banner Disclosed in HTTP Headers",
                    description=(
                        "The web server advertises its underlying technology stack (e.g. Server, X-Powered-By) "
                        "in response headers."
                    ),
                    category="Information Disclosure",
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.CONFIRMED,
                    affected_url=response.url,
                    evidence=f"Disclosed headers: {', '.join(disclosed)}",
                    detection_method="Passive inspection of HTTP response headers.",
                    reproduction_steps=f"Inspect response headers on GET {response.url}.",
                    impact="Reveals web server and framework identity to external parties.",
                    remediation="Remove or sanitize 'Server' and 'X-Powered-By' headers in server configuration.",
                    cwe_id="CWE-200",
                    heuristic_score=1.0,
                    response_status=response.status_code,
                    method=response.method,
                )
            )

        return findings
