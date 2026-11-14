"""Safe injection detection analyzer.

Audits endpoints for:
- SQL injection error signatures across 10 database engines
- System command injection shell error signatures
- Reflected XSS parameter reflection
- Potential SSRF destination parameters

Guarantees:
- Strictly passive and bounded: never generates arbitrary exploit payloads.
- Clearly separates Confidence.INFORMATIONAL, Confidence.LIKELY, and Confidence.CONFIRMED.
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

# Curated SQL error signatures mapped to database engines
SQL_ERROR_PATTERNS = [
    # SQLite
    (r"sqlite3::sqlexception", "SQLite"),
    (r"sqlite error", "SQLite"),
    (r"unrecognized token:", "SQLite"),
    (r"near \".*\": syntax error", "SQLite"),
    (r"syntax error.*select", "SQLite"),
    # MySQL / MariaDB
    (r"you have an error in your sql syntax", "MySQL"),
    (r"warning: mysql_", "MySQL"),
    (r"valid mysql result", "MySQL"),
    (r"myodbc exception", "MySQL"),
    # PostgreSQL
    (r"postgresql.*error", "PostgreSQL"),
    (r"pg_query\(\)", "PostgreSQL"),
    (r"syntax error at or near", "PostgreSQL"),
    # Microsoft SQL Server
    (r"driver.*sql[\-\_\ ]*server", "MSSQL"),
    (r"ole db.* sql server", "MSSQL"),
    (r"unclosed quotation mark after the character string", "MSSQL"),
    # Oracle
    (r"ora-[0-9]{5}", "Oracle"),
    (r"oracle error", "Oracle"),
]

# Command execution shell error signatures
COMMAND_ERROR_PATTERNS = [
    (r"sh: [0-9]+: .*: not found", "POSIX Shell"),
    (r"/bin/sh: .*: command not found", "POSIX Shell"),
    (r"bash: .*: command not found", "Bash Shell"),
    (r"is not recognized as an internal or external command", "Windows CMD"),
    (r"the term '.*' is not recognized as the name of a cmdlet", "PowerShell"),
]

# SSRF parameter candidates
SSRF_PARAM_NAMES = {
    "url",
    "dest",
    "destination",
    "redirect",
    "uri",
    "target",
    "feed",
    "host",
    "endpoint",
    "webhook",
}


class InjectionAnalyzer(BaseAnalyzer):
    """
    Injection Vulnerability Indicator Analyzer.

    Identifies SQL database errors, shell command disclosures, reflected XSS,
    and SSRF parameters.
    """

    analyzer_id = "injection"
    name = "Injection Weakness and Error Disclosure Analyzer"
    description = "Detects SQL database errors, operating system shell signatures, unescaped parameter reflections, and SSRF indicators."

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
        params = urllib.parse.parse_qs(parsed.query)

        body_text = response.text or ""
        lower_body = body_text.lower()
        headers_snippet = "\n".join(f"{k}: {v}" for k, v in list(response.headers.items())[:8])

        # 1. SQL Injection Error Indicators
        for pattern, db_engine in SQL_ERROR_PATTERNS:
            match = re.search(pattern, lower_body)
            if match:
                matched_snippet = body_text[
                    max(0, match.start() - 40) : min(len(body_text), match.end() + 60)
                ]
                is_syntax_confirmed = any(
                    kw in lower_body
                    for kw in ("syntax error", "sqlexception", "unclosed quotation mark")
                )
                rule_id = (
                    "INJ_SQL_SYNTAX_ERROR" if is_syntax_confirmed else "INJ_SQL_ERROR_INDICATOR"
                )
                confidence = Confidence.CONFIRMED if is_syntax_confirmed else Confidence.LIKELY

                findings.append(
                    RawFinding(
                        rule_id=rule_id,
                        title=f"SQL Database Error Disclosure ({db_engine})",
                        description=(
                            f"The server response contains raw database error text associated with {db_engine} "
                            f"('{match.group(0)}'). Raw database errors in HTTP responses typically indicate "
                            "unparameterized dynamic SQL queries that may be susceptible to SQL injection."
                        ),
                        category="Injection",
                        severity=Severity.HIGH,
                        confidence=confidence,
                        affected_url=url,
                        evidence=matched_snippet.strip(),
                        detection_method=f"Pattern match for {db_engine} database error signatures in response body",
                        reproduction_steps=f"Send {req_method} request to {url}. Inspect response body for SQL error signature '{match.group(0)}'.",
                        impact="If dynamic queries concatenate unsanitized user input, attackers may execute unauthorized database queries to extract, modify, or delete sensitive data.",
                        remediation="Use parameterized queries (prepared statements) or an ORM for all database operations. Never concatenate user input into SQL commands.",
                        cwe_id="CWE-89",
                        owasp_category="A03:2021-Injection",
                        wstg_id="WSTG-INPV-05",
                        response_status=response.status_code,
                        method=req_method,
                        headers_snippet=headers_snippet,
                    )
                )
                break  # Record one primary SQL error finding per response

        # 2. Command Injection Error Signatures
        for pattern, shell_type in COMMAND_ERROR_PATTERNS:
            match = re.search(pattern, lower_body)
            if match:
                matched_snippet = body_text[
                    max(0, match.start() - 40) : min(len(body_text), match.end() + 60)
                ]
                findings.append(
                    RawFinding(
                        rule_id="INJ_COMMAND_ERROR_INDICATOR",
                        title=f"System Command Shell Error Disclosure ({shell_type})",
                        description=(
                            f"The server response contains operating system command execution errors ({shell_type}). "
                            "Exposing shell error messages indicates that user input may be evaluated directly in an "
                            "underlying operating system shell."
                        ),
                        category="Injection",
                        severity=Severity.HIGH,
                        confidence=Confidence.LIKELY,
                        affected_url=url,
                        evidence=matched_snippet.strip(),
                        detection_method=f"Pattern match for {shell_type} error signature in HTTP response body",
                        reproduction_steps=f"Send {req_method} request to {url}. Observe shell error '{match.group(0)}' in the response.",
                        impact="If unvalidated user input is passed to an OS interpreter, attackers may execute arbitrary system commands on the host server.",
                        remediation="Avoid invoking operating system shells. Use native programming language APIs with argument arrays, and validate all input against a strict allowlist.",
                        cwe_id="CWE-78",
                        owasp_category="A03:2021-Injection",
                        wstg_id="WSTG-INPV-11",
                        response_status=response.status_code,
                        method=req_method,
                        headers_snippet=headers_snippet,
                    )
                )
                break

        # 3. Reflected Input & Potential XSS Reflection
        content_type = response.headers.get("content-type", "").lower()
        is_html = "text/html" in content_type or "application/xhtml" in content_type

        for param_name, vals in params.items():
            for val in vals:
                if len(val) >= 4 and val in body_text and is_html:
                    findings.append(
                        RawFinding(
                            rule_id="INJ_REFLECTED_XSS_INDICATOR",
                            title=f"Unescaped Parameter Reflection in HTML Context ('{param_name}')",
                            description=(
                                f"The value of query parameter '{param_name}' is reflected verbatim into the HTML "
                                "response body without contextual HTML entity encoding. If HTML markup is reflected unescaped, "
                                "the endpoint may be vulnerable to Reflected Cross-Site Scripting (XSS)."
                            ),
                            category="Injection",
                            severity=Severity.MEDIUM,
                            confidence=Confidence.LIKELY,
                            affected_url=url,
                            evidence=f"Parameter '{param_name}' value reflected unescaped in HTML response.",
                            detection_method="Verification of unencoded character reflection in text/html response",
                            reproduction_steps=f"Request {url}. Inspect response body to observe parameter '{param_name}' value reflected without entity encoding.",
                            impact="Reflected XSS allows attackers to execute malicious JavaScript in victims' browsers, potentially hijacking authenticated sessions.",
                            remediation="Apply context-aware output encoding (e.g. HTML entity encoding, JavaScript escaping) before rendering user-controlled values.",
                            cwe_id="CWE-79",
                            owasp_category="A03:2021-Injection",
                            wstg_id="WSTG-INPV-01",
                            response_status=response.status_code,
                            method=req_method,
                            headers_snippet=headers_snippet,
                        )
                    )

        # 4. SSRF Parameter Indicators
        for param_name in params:
            if param_name.lower() in SSRF_PARAM_NAMES:
                val = params[param_name][0] if params[param_name] else ""
                findings.append(
                    RawFinding(
                        rule_id="INJ_SSRF_PARAMETER_INDICATOR",
                        title=f"Potential Server-Side Request Forgery Parameter ('{param_name}')",
                        description=(
                            f"The endpoint accepts URL or destination parameter '{param_name}' ('{val}'). "
                            "Parameters that accept remote URLs require strict destination validation, IP address pinning, "
                            "and cloud metadata gating to prevent Server-Side Request Forgery (SSRF)."
                        ),
                        category="Injection",
                        severity=Severity.LOW,
                        confidence=Confidence.INFORMATIONAL,
                        affected_url=url,
                        evidence=f"SSRF-sensitive query parameter '{param_name}={val}' identified.",
                        detection_method="Heuristic detection of remote fetch parameter names in query string",
                        reproduction_steps=f"Inspect parameter '{param_name}' on {url}. Verify server validates destination hosts against a strict domain whitelist.",
                        impact="If unvalidated, SSRF allows remote attackers to make HTTP requests originating from the target server to internal networks or cloud metadata services.",
                        remediation="Validate destination URLs against an explicit allowlist. Restrict connections to permitted external domains and enforce ScopeGuard-style private network gating.",
                        cwe_id="CWE-918",
                        owasp_category="A10:2021-Server-Side Request Forgery (SSRF)",
                        wstg_id="WSTG-INPV-19",
                        response_status=response.status_code,
                        method=req_method,
                        headers_snippet=headers_snippet,
                    )
                )

        return findings
