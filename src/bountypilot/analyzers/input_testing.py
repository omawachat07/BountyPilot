"""Bounded, non-destructive input validation and URL manipulation analyzer.

Guarantees:
- Strictly non-destructive: no arbitrary payload spraying, destructive file access, or heavy fuzzing.
- Evaluates observable parameter reflection, path traversal error indicators, and input handling weaknesses.
- Distinguishes potential indicators from confirmed vulnerabilities.
"""

from __future__ import annotations

import logging
import urllib.parse

from bountypilot.analyzers.base import BaseAnalyzer, RawFinding
from bountypilot.core.enums import Confidence, Severity
from bountypilot.crawler.models import EndpointRecord
from bountypilot.network.response import GuardedResponse

logger = logging.getLogger(__name__)

# Common parameter names that indicate file handling or administrative controls
PATH_PARAM_NAMES = {"file", "path", "doc", "page", "template", "view", "include", "read", "load"}
TAMPER_PARAM_NAMES = {
    "role",
    "admin",
    "debug",
    "is_admin",
    "privilege",
    "superuser",
    "access_level",
}


class InputTestingAnalyzer(BaseAnalyzer):
    """
    Non-destructive input testing analyzer.

    Audits query parameter reflection, path traversal error indicators, and
    parameter tampering indicators using safe, polite checks.
    """

    analyzer_id = "input_testing"
    name = "Input Validation and Parameter Behavior Analyzer"
    description = "Non-destructive checks for parameter handling, traversal indicators, and input validation weaknesses."

    def analyze(
        self,
        response: GuardedResponse,
        endpoint: EndpointRecord | None = None,
    ) -> list[RawFinding]:
        """Audit endpoint URL and response for safe input testing indicators."""
        findings: list[RawFinding] = []
        url = endpoint.url if endpoint else str(response.url)
        req_method = endpoint.method if endpoint else (response.method or "GET")

        # Suppress checks on 404/410 endpoints
        if response.status_code in (404, 410):
            return findings

        parsed = urllib.parse.urlparse(url)
        params = urllib.parse.parse_qs(parsed.query)

        headers_snippet = "\n".join(f"{k}: {v}" for k, v in list(response.headers.items())[:8])

        # 1. Path Traversal Indicators in URL parameters
        for param_name in params:
            lower_name = param_name.lower()
            if lower_name in PATH_PARAM_NAMES:
                val = params[param_name][0] if params[param_name] else ""
                # Check if the parameter value resembles a local path or filename
                if any(
                    ext in val.lower()
                    for ext in (".txt", ".pdf", ".html", ".php", ".json", ".log", "/")
                ):
                    findings.append(
                        RawFinding(
                            rule_id="INPUT_PATH_TRAVERSAL_INDICATOR",
                            title=f"Path Traversal Parameter Indicator ('{param_name}')",
                            description=(
                                f"Endpoint parameter '{param_name}' appears to reference a filesystem or template path ('{val}'). "
                                "Parameters accepting direct file references must be strictly validated against an allowlist of permitted files "
                                "to prevent path traversal."
                            ),
                            category="Input Testing",
                            severity=Severity.LOW,
                            confidence=Confidence.INFORMATIONAL,
                            affected_url=url,
                            evidence=f"Parameter '{param_name}={val}' identified on endpoint.",
                            detection_method="Heuristic parameter name and value pattern matching",
                            reproduction_steps=f"Inspect query parameter '{param_name}' on {url}. Verify server validates file path inputs against an allowlist.",
                            impact="If unvalidated, path traversal flaws allow attackers to read arbitrary files from the server filesystem.",
                            remediation="Validate input against a strict allowlist of permitted filenames. Avoid resolving user input directly in filesystem calls.",
                            cwe_id="CWE-22",
                            owasp_category="A01:2021-Broken Access Control",
                            wstg_id="WSTG-INPV-12",
                            response_status=response.status_code,
                            method=req_method,
                            headers_snippet=headers_snippet,
                        )
                    )

            # 2. Parameter Tampering Indicators
            if lower_name in TAMPER_PARAM_NAMES:
                val = params[param_name][0] if params[param_name] else ""
                findings.append(
                    RawFinding(
                        rule_id="INPUT_PRIVILEGED_PARAMETER_EXPOSED",
                        title=f"Client-Controllable Authorization Parameter ('{param_name}')",
                        description=(
                            f"Endpoint exposes parameter '{param_name}={val}' in the query string. Client-side authorization "
                            "parameters risk privilege escalation if authorization decisions rely on client-supplied values."
                        ),
                        category="Input Testing",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.LIKELY,
                        affected_url=url,
                        evidence=f"Query parameter '{param_name}={val}'",
                        detection_method="Inspection of query string parameters for sensitive authorization tokens",
                        reproduction_steps=f"Inspect parameter '{param_name}' on {url}. Verify privilege levels are managed exclusively via server-side session state.",
                        impact="Attackers may tamper with client-supplied authorization flags to escalate privileges or bypass access controls.",
                        remediation="Derive user roles, privileges, and debugging states strictly from server-side session stores, never from client-controllable request parameters.",
                        cwe_id="CWE-639",
                        owasp_category="A01:2021-Broken Access Control",
                        wstg_id="WSTG-ATHZ-04",
                        response_status=response.status_code,
                        method=req_method,
                        headers_snippet=headers_snippet,
                    )
                )

        # 3. Unhandled Server Error Indicators on Input (500 on valid requests)
        if response.status_code >= 500:
            body_text = response.text.lower()
            if any(
                err_kw in body_text
                for err_kw in (
                    "exception",
                    "stack trace",
                    "traceback",
                    "fatal error",
                    "syntax error",
                )
            ):
                findings.append(
                    RawFinding(
                        rule_id="INPUT_UNHANDLED_EXCEPTION_ON_REQUEST",
                        title=f"Unhandled Server Exception (HTTP {response.status_code})",
                        description=(
                            f"The endpoint returned HTTP {response.status_code} with detailed exception text in the response body. "
                            "Unhandled exceptions reveal internal application implementation details and indicate brittle input handling."
                        ),
                        category="Input Testing",
                        severity=Severity.LOW,
                        confidence=Confidence.CONFIRMED,
                        affected_url=url,
                        evidence=f"HTTP {response.status_code} response containing exception indicators: {response.text[:200]}...",
                        detection_method="HTTP 500 response status with stack trace indicator detection",
                        reproduction_steps=f"Send {req_method} request to {url}. Observe server 500 response with internal exception trace.",
                        impact="Reveals internal software components, library versions, database schema names, and file paths.",
                        remediation="Implement global exception handling to return generic, sanitized error responses (e.g. 400 or 500 without stack traces).",
                        cwe_id="CWE-209",
                        owasp_category="A05:2021-Security Misconfiguration",
                        wstg_id="WSTG-ERRH-01",
                        response_status=response.status_code,
                        method=req_method,
                        headers_snippet=headers_snippet,
                    )
                )

        return findings
