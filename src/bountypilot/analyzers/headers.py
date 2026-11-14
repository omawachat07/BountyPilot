"""Analyzer evaluating HTTP security headers."""

from bountypilot.analyzers.base import BaseAnalyzer, RawFinding
from bountypilot.core.enums import Confidence, Severity
from bountypilot.crawler.models import EndpointRecord
from bountypilot.network.response import GuardedResponse


class SecurityHeadersAnalyzer(BaseAnalyzer):
    """Inspects HTTP responses for the presence and configuration of standard security headers."""

    @property
    def analyzer_id(self) -> str:
        return "passive.headers"

    @property
    def name(self) -> str:
        return "HTTP Security Headers Analyzer"

    def analyze(
        self,
        response: GuardedResponse,
        _endpoint: EndpointRecord | None = None,
    ) -> list[RawFinding]:
        findings: list[RawFinding] = []

        # Non-existent resources should not be flagged for missing page-level security headers
        if response.status_code in (404, 410):
            return findings

        headers_lower = {k.lower(): v for k, v in response.headers.items()}
        is_https = response.url.startswith("https://")

        # 1. Content-Security-Policy
        csp = headers_lower.get("content-security-policy")
        if not csp:
            findings.append(
                RawFinding(
                    rule_id="SEC_HDR_NO_CSP",
                    title="Missing Content-Security-Policy Header",
                    description=(
                        "The response does not specify a Content-Security-Policy (CSP) header. "
                        "A robust CSP mitigates cross-site scripting (XSS) and data injection attacks "
                        "by restricting where resources can be loaded from."
                    ),
                    category="Security Headers",
                    severity=Severity.LOW,
                    confidence=Confidence.CONFIRMED,
                    affected_url=response.url,
                    evidence=f"Headers inspected on HTTP {response.status_code}: Content-Security-Policy header absent.",
                    detection_method="Passive inspection of HTTP response headers.",
                    reproduction_steps=f"Inspect response headers for {response.url} via GET request.",
                    impact="Elevated risk of script injection and unauthorized resource embedding.",
                    remediation=(
                        "Define a strict Content-Security-Policy header specifying trusted script, "
                        "style, and frame origins (e.g. default-src 'self')."
                    ),
                    cwe_id="CWE-693",
                    heuristic_score=3.5,
                    response_status=response.status_code,
                    method=response.method,
                )
            )

        # 2. Strict-Transport-Security (HSTS) on HTTPS pages
        if is_https:
            hsts = headers_lower.get("strict-transport-security")
            if not hsts:
                findings.append(
                    RawFinding(
                        rule_id="SEC_HDR_NO_HSTS",
                        title="Missing HTTP Strict-Transport-Security (HSTS) Header",
                        description=(
                            "The HTTPS response lacks a Strict-Transport-Security header. HSTS forces "
                            "user agents to communicate exclusively over secure HTTPS channels, preventing "
                            "SSL-stripping man-in-the-middle attacks."
                        ),
                        category="Cryptography & Transport",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.CONFIRMED,
                        affected_url=response.url,
                        evidence=f"Headers inspected on HTTP {response.status_code}: Strict-Transport-Security header absent on HTTPS endpoint.",
                        detection_method="Passive inspection of HTTPS response headers.",
                        reproduction_steps=f"Send GET request to {response.url} and observe missing HSTS header.",
                        impact="Adversaries in an active network position could intercept or downgrade HTTPS connections.",
                        remediation="Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' to all HTTPS responses.",
                        cwe_id="CWE-319",
                        heuristic_score=5.0,
                        response_status=response.status_code,
                        method=response.method,
                    )
                )

        # 3. X-Content-Type-Options
        xcto = headers_lower.get("x-content-type-options")
        if not xcto or "nosniff" not in xcto.lower():
            findings.append(
                RawFinding(
                    rule_id="SEC_HDR_NO_XCTO",
                    title="Missing or Ineffective X-Content-Type-Options Header",
                    description=(
                        "The response does not include 'X-Content-Type-Options: nosniff'. "
                        "This allows legacy browsers to MIME-sniff the response body away from the "
                        "declared Content-Type, potentially executing non-executable content as script."
                    ),
                    category="Security Headers",
                    severity=Severity.LOW,
                    confidence=Confidence.CONFIRMED,
                    affected_url=response.url,
                    evidence=f"Observed X-Content-Type-Options: '{xcto or 'None'}' on HTTP {response.status_code}.",
                    detection_method="Passive inspection of HTTP response headers.",
                    reproduction_steps=f"Inspect headers on GET {response.url} for 'X-Content-Type-Options: nosniff'.",
                    impact="MIME-sniffing may permit cross-site script execution from uploaded media or text.",
                    remediation="Configure the web server to send 'X-Content-Type-Options: nosniff'.",
                    cwe_id="CWE-693",
                    heuristic_score=2.5,
                    response_status=response.status_code,
                    method=response.method,
                )
            )

        # 4. Clickjacking Protection (X-Frame-Options or CSP frame-ancestors)
        xfo = headers_lower.get("x-frame-options")
        has_frame_ancestors = csp is not None and "frame-ancestors" in csp.lower()
        if not xfo and not has_frame_ancestors:
            findings.append(
                RawFinding(
                    rule_id="SEC_HDR_NO_CLICKJACKING_DEFENSE",
                    title="Missing Clickjacking Defense (X-Frame-Options / frame-ancestors)",
                    description=(
                        "The response lacks both an X-Frame-Options header and a CSP frame-ancestors "
                        "directive. This allows the page to be embedded within unauthorized <iframe> elements, "
                        "enabling clickjacking UI-redirection attacks."
                    ),
                    category="Security Headers",
                    severity=Severity.LOW,
                    confidence=Confidence.CONFIRMED,
                    affected_url=response.url,
                    evidence=f"Neither X-Frame-Options nor CSP frame-ancestors found in headers on HTTP {response.status_code}.",
                    detection_method="Passive inspection of framing control headers.",
                    reproduction_steps=f"Inspect headers on GET {response.url} for framing restrictions.",
                    impact="Untrusted websites can embed this page in a hidden frame to trick users into executing unintended clicks.",
                    remediation="Set 'X-Frame-Options: DENY' (or 'SAMEORIGIN'), or configure 'Content-Security-Policy: frame-ancestors 'self''.",
                    cwe_id="CWE-1021",
                    heuristic_score=3.0,
                    response_status=response.status_code,
                    method=response.method,
                )
            )

        # 5. Referrer-Policy
        ref_pol = headers_lower.get("referrer-policy")
        if not ref_pol:
            findings.append(
                RawFinding(
                    rule_id="SEC_HDR_NO_REFERRER_POLICY",
                    title="Missing Referrer-Policy Header",
                    description=(
                        "The response does not explicitly specify a Referrer-Policy header. "
                        "A restrictive policy prevents sensitive URLs or query parameters from being leaked "
                        "in the HTTP Referer header to external origins."
                    ),
                    category="Information Disclosure",
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.CONFIRMED,
                    affected_url=response.url,
                    evidence=f"Referrer-Policy header absent on HTTP {response.status_code}.",
                    detection_method="Passive inspection of HTTP response headers.",
                    reproduction_steps=f"Inspect headers on GET {response.url}.",
                    impact="Potentially leaks full path and query parameters to outbound third-party links.",
                    remediation="Set 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer'.",
                    cwe_id="CWE-200",
                    heuristic_score=1.0,
                    response_status=response.status_code,
                    method=response.method,
                )
            )

        return findings
