"""Analyzer detecting insecure mixed-content references on HTTPS pages."""

from bountypilot.analyzers.base import BaseAnalyzer, RawFinding
from bountypilot.core.enums import Confidence, Severity
from bountypilot.crawler.models import EndpointRecord
from bountypilot.crawler.parser import extract_links_from_html
from bountypilot.network.response import GuardedResponse


class MixedContentAnalyzer(BaseAnalyzer):
    """Detects cleartext HTTP assets embedded within secure HTTPS pages."""

    @property
    def analyzer_id(self) -> str:
        return "passive.mixed_content"

    @property
    def name(self) -> str:
        return "Mixed Content Analyzer"

    def analyze(
        self,
        response: GuardedResponse,
        _endpoint: EndpointRecord | None = None,
    ) -> list[RawFinding]:
        findings: list[RawFinding] = []

        # Mixed content only applies when the host page is served over HTTPS
        if not response.url.startswith("https://"):
            return findings

        # Only parse HTML responses
        ct = response.content_type
        if not ("text/html" in ct or "application/xhtml+xml" in ct):
            return findings

        extractor = extract_links_from_html(response.text, base_url=response.url)
        if not extractor.insecure_asset_urls:
            return findings

        # Deduplicate insecure links
        unique_insecure = sorted(set(extractor.insecure_asset_urls))
        active_insecure = [
            u
            for u in unique_insecure
            if any(ext in u.lower() for ext in (".js", ".css")) or "script" in u.lower()
        ]

        severity = Severity.MEDIUM if active_insecure else Severity.LOW

        findings.append(
            RawFinding(
                rule_id="MIXED_CONTENT_DETECTED",
                title="Mixed Content: Insecure HTTP Resources on HTTPS Page",
                description=(
                    "The HTTPS page references one or more external subresources over unencrypted HTTP. "
                    "Modern browsers may block these resources or downgrade the security assurances of the origin."
                ),
                category="Cryptography & Transport",
                severity=severity,
                confidence=Confidence.CONFIRMED,
                affected_url=response.url,
                evidence=f"Insecure HTTP resource references discovered ({len(unique_insecure)}): {', '.join(unique_insecure[:5])}",
                detection_method="Passive HTML parsing of resource tags (<script>, <img>, <link>, <iframe>).",
                reproduction_steps=f"Inspect HTML source of {response.url} for 'http://' resource URLs.",
                impact="Unencrypted assets can be altered in transit by an active adversary, bypassing page integrity.",
                remediation="Update all resource references to use relative protocol ('//') or explicit 'https://' URLs.",
                cwe_id="CWE-311",
                heuristic_score=5.0 if severity == Severity.MEDIUM else 3.5,
                extra_details={"insecure_urls": unique_insecure},
                response_status=response.status_code,
                method=response.method,
            )
        )

        return findings
