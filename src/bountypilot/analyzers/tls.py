"""Analyzer evaluating TLS transport and HTTPS configuration."""

from bountypilot.analyzers.base import BaseAnalyzer, RawFinding
from bountypilot.core.enums import Confidence, Severity
from bountypilot.crawler.models import EndpointRecord
from bountypilot.network.response import GuardedResponse


class TlsHttpsAnalyzer(BaseAnalyzer):
    """Evaluates transport protocol security and cleartext communication."""

    @property
    def analyzer_id(self) -> str:
        return "passive.tls"

    @property
    def name(self) -> str:
        return "TLS and HTTPS Transport Analyzer"

    def analyze(
        self,
        response: GuardedResponse,
        _endpoint: EndpointRecord | None = None,
    ) -> list[RawFinding]:
        findings: list[RawFinding] = []

        # If endpoint communicates over plain HTTP
        if response.url.startswith("http://"):
            findings.append(
                RawFinding(
                    rule_id="TRANS_CLEARTEXT_HTTP",
                    title="Cleartext HTTP Communication Detected",
                    description=(
                        "The application served an assessment endpoint over unencrypted cleartext HTTP. "
                        "All data transmitted across this channel—including headers, form fields, and "
                        "session credentials—is vulnerable to passive eavesdropping and tampering."
                    ),
                    category="Cryptography & Transport",
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    affected_url=response.url,
                    evidence=f"Endpoint accessed over cleartext scheme: {response.url}",
                    detection_method="Passive inspection of request/response URL scheme.",
                    reproduction_steps=f"Access {response.url} using plain HTTP.",
                    impact="Adversaries in a privileged network position can eavesdrop on and tamper with user traffic.",
                    remediation="Enforce HTTPS across all application endpoints and configure HTTP-to-HTTPS 301 redirection.",
                    cwe_id="CWE-319",
                    heuristic_score=7.0,
                    response_status=response.status_code,
                    method=response.method,
                )
            )

        return findings
