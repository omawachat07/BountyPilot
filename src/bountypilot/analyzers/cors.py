"""Safe active CORS policy analyzer using a benign sentinel origin."""

from bountypilot.analyzers.base import BaseAnalyzer, RawFinding
from bountypilot.core.enums import Confidence, Severity
from bountypilot.crawler.models import EndpointRecord
from bountypilot.network.client import GuardedHttpClient
from bountypilot.network.response import GuardedResponse


class CorsPolicyAnalyzer(BaseAnalyzer):
    """
    Evaluates CORS configuration using non-destructive OPTIONS/GET probes with a sentinel origin.

    Does NOT send credentials or attempt to access private data.
    """

    def __init__(
        self,
        client: GuardedHttpClient | None = None,
        sentinel_origin: str = "https://bountypilot.sentinel.local",
    ) -> None:
        self.client = client
        self.sentinel_origin = sentinel_origin

    @property
    def analyzer_id(self) -> str:
        return "active.cors"

    @property
    def name(self) -> str:
        return "CORS Policy Inspector"

    def analyze(
        self,
        response: GuardedResponse,
        _endpoint: EndpointRecord | None = None,
    ) -> list[RawFinding]:
        """
        Perform harmless CORS preflight probe against endpoint using benign sentinel origin.
        """
        findings: list[RawFinding] = []
        if not self.client:
            return findings

        # Send benign OPTIONS preflight with Origin header
        headers = {
            "Origin": self.sentinel_origin,
            "Access-Control-Request-Method": "GET",
        }

        try:
            cors_resp = self.client.options(response.url, headers=headers)
        except Exception:
            # If OPTIONS is rejected or fails, try GET with Origin header
            try:
                cors_resp = self.client.get(response.url, headers=headers)
            except Exception:
                return findings

        resp_headers = {k.lower(): v for k, v in cors_resp.headers.items()}
        acao = resp_headers.get("access-control-allow-origin")
        acac = resp_headers.get("access-control-allow-credentials", "").lower() == "true"

        if not acao:
            return findings

        # Case 1: Arbitrary Origin Reflection with Credentials
        if acao.strip() == self.sentinel_origin and acac:
            findings.append(
                RawFinding(
                    rule_id="CORS_ORIGIN_REFLECTION_WITH_CREDENTIALS",
                    title="CORS Arbitrary Origin Reflection with Credentials Permitted",
                    description=(
                        f"The server reflected the arbitrary sentinel origin ('{self.sentinel_origin}') in "
                        "the 'Access-Control-Allow-Origin' header and set 'Access-Control-Allow-Credentials: true'. "
                        "This configuration permits untrusted third-party origins to execute authenticated "
                        "cross-origin requests and read sensitive response data."
                    ),
                    category="Access Control & CORS",
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    affected_url=response.url,
                    evidence=(
                        f"Reflected Access-Control-Allow-Origin: '{acao}', "
                        f"Access-Control-Allow-Credentials: 'true'. "
                        f"Probed with Sentinel Origin: '{self.sentinel_origin}'."
                    ),
                    detection_method="Non-destructive OPTIONS probe with benign sentinel origin.",
                    reproduction_steps=f"Send OPTIONS or GET to {response.url} with 'Origin: {self.sentinel_origin}'.",
                    impact="Untrusted web domains can read private user data and bypass cross-origin protections.",
                    remediation="Explicitly whitelist trusted origins rather than reflecting the request Origin header.",
                    cwe_id="CWE-942",
                    heuristic_score=8.0,
                )
            )

        # Case 2: Arbitrary Origin Reflection without Credentials
        elif acao.strip() == self.sentinel_origin:
            findings.append(
                RawFinding(
                    rule_id="CORS_ORIGIN_REFLECTION_ANONYMOUS",
                    title="CORS Arbitrary Origin Reflection",
                    description=(
                        f"The server reflected the arbitrary sentinel origin ('{self.sentinel_origin}') in "
                        "the 'Access-Control-Allow-Origin' header. Although credentials are not explicitly allowed, "
                        "overly permissive origins expand the attack surface for intranet and data enumeration."
                    ),
                    category="Access Control & CORS",
                    severity=Severity.LOW,
                    confidence=Confidence.CONFIRMED,
                    affected_url=response.url,
                    evidence=f"Reflected ACAO: '{acao}'.",
                    detection_method="Non-destructive probe with benign sentinel origin.",
                    reproduction_steps=f"Send GET to {response.url} with 'Origin: {self.sentinel_origin}'.",
                    impact="Allows external domains to read unauthenticated responses from internal or restricted endpoints.",
                    remediation="Validate Origin headers against a strict whitelist of authorized origins.",
                    cwe_id="CWE-942",
                    heuristic_score=3.5,
                )
            )

        # Case 3: Insecure Null Origin Allowed
        elif acao.strip().lower() == "null":
            findings.append(
                RawFinding(
                    rule_id="CORS_NULL_ORIGIN_ALLOWED",
                    title="CORS Permissive 'null' Origin Permitted",
                    description=(
                        "The server configured 'Access-Control-Allow-Origin: null'. Sandboxed iframes and "
                        "local file origins can assume the null origin, bypassing origin restrictions."
                    ),
                    category="Access Control & CORS",
                    severity=Severity.MEDIUM if acac else Severity.LOW,
                    confidence=Confidence.CONFIRMED,
                    affected_url=response.url,
                    evidence=f"ACAO: 'null', ACAC: '{acac}'.",
                    detection_method="Passive inspection of preflight response.",
                    reproduction_steps=f"Inspect ACAO on {response.url}.",
                    impact="Sandboxed frames or data: URIs can make authorized requests to this endpoint.",
                    remediation="Do not specify 'null' in Access-Control-Allow-Origin; use explicit trusted domain names.",
                    cwe_id="CWE-942",
                    heuristic_score=5.0 if acac else 3.0,
                )
            )

        # Case 4: Wildcard with credentials
        elif acao.strip() == "*" and acac:
            findings.append(
                RawFinding(
                    rule_id="CORS_WILDCARD_WITH_CREDENTIALS",
                    title="Invalid and Insecure CORS Policy (Wildcard with Credentials)",
                    description=(
                        "The server returned 'Access-Control-Allow-Origin: *' alongside "
                        "'Access-Control-Allow-Credentials: true'. Standards-compliant browsers reject this, "
                        "but it indicates a flawed CORS policy design."
                    ),
                    category="Access Control & CORS",
                    severity=Severity.LOW,
                    confidence=Confidence.CONFIRMED,
                    affected_url=response.url,
                    evidence="ACAO: '*', ACAC: 'true'.",
                    detection_method="Non-destructive preflight evaluation.",
                    reproduction_steps=f"Send OPTIONS to {response.url}.",
                    impact="Configuration flaw; modern browsers block execution, but legacy agents may exhibit erratic behavior.",
                    remediation="Specify explicit origin names when Access-Control-Allow-Credentials is enabled.",
                    cwe_id="CWE-942",
                    heuristic_score=3.0,
                )
            )

        return findings
