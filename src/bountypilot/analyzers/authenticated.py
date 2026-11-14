"""Safe access control and authorization indicator analyzer.

Audits endpoints for:
- Authentication tokens / credentials exposed in URL query strings (AUTH_CREDENTIALS_IN_QUERY_STRING)
- Insecure direct object reference (IDOR / BOLA) path patterns (AUTH_IDOR_PATH_INDICATOR)
- IDOR / account ID query parameter indicators (AUTH_IDOR_PARAMETER_INDICATOR)

Guarantees:
- Strictly non-destructive: identifies architectural patterns without unauthorized multi-tenant tampering.
- Distinguishes potential indicators from verified violations.
"""

from __future__ import annotations

import logging
import re
import urllib.parse

from bountypilot.analyzers.base import BaseAnalyzer, RawFinding
from bountypilot.core.enums import Confidence, Severity
from bountypilot.crawler.models import EndpointRecord
from bountypilot.network.response import GuardedResponse

logger = logging.getLogger(__name__)

# Common IDOR parameter names
IDOR_PARAM_NAMES = {
    "user_id",
    "userid",
    "account_id",
    "accountid",
    "profile_id",
    "basket_id",
    "order_id",
    "doc_id",
}

# Regex matching resource paths with numeric or UUID identifiers (e.g. /users/123, /accounts/uuid)
IDOR_PATH_PATTERN = re.compile(
    r"/(users?|accounts?|profiles?|baskets?|orders?|invoices?|documents?)/([0-9]+|[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})",
    re.IGNORECASE,
)


class AccessControlAnalyzer(BaseAnalyzer):
    """Audits endpoints for IDOR / BOLA indicators and credentials in query strings."""

    analyzer_id = "access_control"
    name = "Authentication & Access Control Architecture Analyzer"
    description = "Non-destructive checks for credentials in URLs, IDOR/BOLA path patterns, and object parameter risks."

    def analyze(
        self,
        response: GuardedResponse,
        endpoint: EndpointRecord | None = None,
    ) -> list[RawFinding]:
        findings: list[RawFinding] = []
        url = endpoint.url if endpoint else str(response.url)
        req_method = endpoint.method if endpoint else (response.method or "GET")

        if response.status_code in (404, 410):
            return findings

        parsed = urllib.parse.urlparse(url)
        path = parsed.path
        params = urllib.parse.parse_qs(parsed.query)
        headers_snippet = "\n".join(f"{k}: {v}" for k, v in list(response.headers.items())[:8])

        # 1. Credentials or Session Tokens Exposed in URL Query Strings
        for param_name, vals in params.items():
            lower_name = param_name.lower()
            if any(
                tok in lower_name
                for tok in (
                    "token",
                    "access_token",
                    "jwt",
                    "apikey",
                    "api_key",
                    "session_id",
                    "sessionid",
                    "auth",
                )
            ):
                val = vals[0] if vals else ""
                if len(val) >= 8:
                    findings.append(
                        RawFinding(
                            rule_id="AUTH_CREDENTIALS_IN_QUERY_STRING",
                            title=f"Authentication Token Transmitted in URL Query String ('{param_name}')",
                            description=(
                                f"The endpoint accepts or references authentication token parameter '{param_name}' in the query string. "
                                "Sensitive tokens in URLs are logged in web server access logs, browser history, reverse proxy logs, "
                                "and HTTP Referer headers, leading to credential leakage."
                            ),
                            category="Access Control",
                            severity=Severity.MEDIUM,
                            confidence=Confidence.CONFIRMED,
                            affected_url=url,
                            evidence=f"Parameter '{param_name}' identified in URL query string.",
                            detection_method="Query parameter token pattern identification in requested URL",
                            reproduction_steps=f"Inspect requested URL {url}. Observe authentication token in query parameter '{param_name}'.",
                            impact="Credentials logged across proxy, server, and browser logs may be recovered by unauthorized parties or intercepted via Referer headers.",
                            remediation="Pass authentication credentials exclusively via standard HTTP request headers (e.g. 'Authorization: Bearer <token>') or secure cookies.",
                            cwe_id="CWE-598",
                            owasp_category="A07:2021-Identification and Authentication Failures",
                            wstg_id="WSTG-INFO-05",
                            response_status=response.status_code,
                            method=req_method,
                            headers_snippet=headers_snippet,
                        )
                    )

        # 2. Insecure Direct Object Reference (IDOR / BOLA) Path Indicators
        idor_path_match = IDOR_PATH_PATTERN.search(path)
        if idor_path_match and response.status_code == 200:
            resource_type = idor_path_match.group(1)
            object_id = idor_path_match.group(2)
            findings.append(
                RawFinding(
                    rule_id="AUTH_IDOR_PATH_INDICATOR",
                    title=f"Insecure Direct Object Reference Indicator on '{resource_type}' (ID: {object_id})",
                    description=(
                        f"Endpoint path '{path}' uses direct object identifier '{object_id}' for resource '{resource_type}'. "
                        "Endpoints referencing individual user data or records via sequential or identifiable object IDs require "
                        "strict server-side record ownership verification on every request to prevent unauthorized access (IDOR / BOLA)."
                    ),
                    category="Access Control",
                    severity=Severity.LOW,
                    confidence=Confidence.INFORMATIONAL,
                    affected_url=url,
                    evidence=f"Direct object reference identified in path: /{resource_type}/{object_id}",
                    detection_method="Regex detection of identifiable object identifier in resource URL path",
                    reproduction_steps=f"Request {url} as authenticated User A, then verify whether User B can access or manipulate the same object ID.",
                    impact="If object-level authorization is missing, an attacker can modify the identifier to access or tamper with data belonging to other users.",
                    remediation="Validate that the authenticated session possesses explicit ownership rights or permissions to access the requested resource ID on every request.",
                    cwe_id="CWE-639",
                    owasp_category="A01:2021-Broken Access Control",
                    wstg_id="WSTG-ATHZ-04",
                    response_status=response.status_code,
                    method=req_method,
                    headers_snippet=headers_snippet,
                )
            )

        # 3. IDOR / BOLA Query Parameter Indicators
        for param_name in params:
            if param_name.lower() in IDOR_PARAM_NAMES and response.status_code == 200:
                val = params[param_name][0] if params[param_name] else ""
                findings.append(
                    RawFinding(
                        rule_id="AUTH_IDOR_PARAMETER_INDICATOR",
                        title=f"Direct Object Reference Parameter ('{param_name}={val}')",
                        description=(
                            f"The query string contains direct object reference parameter '{param_name}'. "
                            "Applications must enforce robust session-to-object authorization checks rather than trusting "
                            "client-specified user or account identifiers."
                        ),
                        category="Access Control",
                        severity=Severity.LOW,
                        confidence=Confidence.INFORMATIONAL,
                        affected_url=url,
                        evidence=f"Parameter '{param_name}={val}' identified on endpoint.",
                        detection_method="Heuristic identification of user/account ID parameter names in query string",
                        reproduction_steps=f"Inspect parameter '{param_name}' on {url}. Test cross-account access using two authorized test accounts.",
                        impact="Attackers can iterate or tamper with the parameter to access records belonging to other tenants or accounts.",
                        remediation="Derive target record identity from the authenticated session context, or verify caller ownership before returning record data.",
                        cwe_id="CWE-639",
                        owasp_category="A01:2021-Broken Access Control",
                        wstg_id="WSTG-ATHZ-04",
                        response_status=response.status_code,
                        method=req_method,
                        headers_snippet=headers_snippet,
                    )
                )

        return findings
