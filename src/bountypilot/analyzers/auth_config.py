"""Authentication and Credential Transport Security Analyzer (Phase 3)."""

import logging
import re
import urllib.parse

from bountypilot.analyzers.base import BaseAnalyzer, RawFinding
from bountypilot.core.enums import Confidence, Severity
from bountypilot.crawler.models import EndpointRecord
from bountypilot.evidence.redactor import sanitize_text_snippet
from bountypilot.network.response import GuardedResponse

logger = logging.getLogger(__name__)

SENSITIVE_PARAM_NAMES = {
    "password",
    "pass",
    "pwd",
    "secret",
    "api_key",
    "apikey",
    "access_token",
    "auth_token",
}


class AuthConfigAnalyzer(BaseAnalyzer):
    """
    Evaluates authentication transport security, credential exposure in URLs,
    and HTTP Basic Authentication posture.
    """

    @property
    def analyzer_id(self) -> str:
        return "auth_config"

    @property
    def name(self) -> str:
        return "Authentication & Credential Transport Security Analyzer"

    def analyze(
        self,
        response: GuardedResponse,
        _endpoint: EndpointRecord | None = None,
    ) -> list[RawFinding]:
        """Inspect response for cleartext authentication flaws or credentials in URL."""
        findings: list[RawFinding] = []
        parsed_url = urllib.parse.urlsplit(response.url)
        is_cleartext = parsed_url.scheme.lower() == "http"

        # 1. HTTP Basic Authentication over Cleartext
        www_auth = response.headers.get("www-authenticate", "")
        if "basic" in www_auth.lower() and is_cleartext:
            findings.append(
                RawFinding(
                    rule_id="AUTH_BASIC_OVER_CLEARTEXT",
                    title="HTTP Basic Authentication Offered Over Cleartext HTTP",
                    description=(
                        "The server requests HTTP Basic Authentication over an unencrypted HTTP channel. "
                        "Base64-encoded credentials can be intercepted by any network intermediary."
                    ),
                    category="Authentication & Cryptography",
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    affected_url=response.url,
                    evidence=f"WWW-Authenticate: {www_auth}",
                    detection_method="Inspection of WWW-Authenticate header on HTTP transport",
                    reproduction_steps=f'curl -s -i "{response.url}" | grep -i www-authenticate',
                    impact="Credential theft and session hijacking by on-path network observers.",
                    remediation="Serve authentication endpoints exclusively over HTTPS with HTTP Strict Transport Security (HSTS).",
                    cwe_id="CWE-319",
                    owasp_category="A02:2021-Cryptographic Failures",
                    wstg_id="WSTG-CRYP-03",
                    response_status=response.status_code,
                    method=response.method,
                )
            )

        # 2. Sensitive Credentials in URL Query String (CWE-598)
        if parsed_url.query:
            query_params = urllib.parse.parse_qs(parsed_url.query)
            for param_key in query_params:
                if param_key.lower() in SENSITIVE_PARAM_NAMES:
                    findings.append(
                        RawFinding(
                            rule_id="AUTH_CREDENTIALS_IN_URL",
                            title=f"Sensitive Credential or Token Transmitted in URL Query Parameter ('{param_key}')",
                            description=(
                                f"The sensitive parameter '{param_key}' is transmitted in the URL query string. "
                                "Query strings are recorded in browser histories, web server access logs, "
                                "proxy logs, and HTTP Referer headers, leading to accidental credential leakage."
                            ),
                            category="Information Disclosure",
                            severity=Severity.MEDIUM,
                            confidence=Confidence.CONFIRMED,
                            affected_url=response.url,
                            evidence=f"Sensitive Query Parameter: {param_key}=[REDACTED]",
                            detection_method="Query parameter name inspection",
                            reproduction_steps=f"Inspect GET request URL query string for '{param_key}'",
                            impact="Credentials logged in cleartext in server logs, proxy caches, and browser histories.",
                            remediation="Submit authentication credentials and tokens in the HTTP request body or Authorization header.",
                            cwe_id="CWE-598",
                            owasp_category="A07:2021-Identification and Authentication Failures",
                            wstg_id="WSTG-INFO-05",
                            response_status=response.status_code,
                            method=response.method,
                        )
                    )

        # 3. Password Input Submitted Over Cleartext HTTP
        if is_cleartext and response.text:
            has_password_field = bool(
                re.search(r"""<input[^>]+type=["']password["']""", response.text, re.IGNORECASE)
            )
            if has_password_field:
                findings.append(
                    RawFinding(
                        rule_id="AUTH_CLEARTEXT_LOGIN_FORM",
                        title="Login Form or Password Field Served Over Insecure Cleartext HTTP",
                        description=(
                            "An HTML form containing a password input field is served over unencrypted HTTP. "
                            "An active attacker can modify the form action, inject malicious JavaScript to capture keystrokes, "
                            "or intercept the submitted credentials in transit."
                        ),
                        category="Authentication Flaw",
                        severity=Severity.HIGH,
                        confidence=Confidence.CONFIRMED,
                        affected_url=response.url,
                        evidence=sanitize_text_snippet(
                            re.search(
                                r"""<form[^>]*>[\s\S]*?<input[^>]+type=["']password["'][^>]*>""",
                                response.text,
                                re.IGNORECASE,
                            ).group(0)[:120]  # type: ignore[union-attr]
                            if re.search(
                                r"""<form[^>]*>[\s\S]*?<input[^>]+type=["']password["'][^>]*>""",
                                response.text,
                                re.IGNORECASE,
                            )
                            else "<input type='password'>"
                        ),
                        detection_method="HTML password field detection on cleartext HTTP scheme",
                        reproduction_steps=f"curl -s \"{response.url}\" | grep -i 'type=[\"\\']password'",
                        impact="Cleartext credential interception and vulnerability to active man-in-the-middle form tampering.",
                        remediation="Enforce HTTPS across the entire application and serve all authentication forms over TLS with HSTS.",
                        cwe_id="CWE-319",
                        owasp_category="A02:2021-Cryptographic Failures",
                        wstg_id="WSTG-CRYP-03",
                        response_status=response.status_code,
                        method=response.method,
                    )
                )

        return findings
