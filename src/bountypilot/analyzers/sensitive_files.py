"""Real sensitive file and configuration exposure analyzer (Phase 3)."""

import logging
import re
import urllib.parse
from typing import Any

from bountypilot.analyzers.base import BaseAnalyzer, RawFinding
from bountypilot.core.enums import Confidence, Severity
from bountypilot.crawler.models import EndpointRecord
from bountypilot.evidence.redactor import sanitize_text_snippet
from bountypilot.network.client import GuardedHttpClient
from bountypilot.network.response import GuardedResponse

logger = logging.getLogger(__name__)

# Curated list of high-value sensitive path signatures for non-destructive probing
SENSITIVE_PATH_DEFINITIONS: list[dict[str, Any]] = [
    {
        "path": "/.git/HEAD",
        "rule_id": "SENSITIVE_GIT_EXPOSED",
        "title": "Exposed Git Repository Metadata (/.git/HEAD)",
        "category": "Source Code Exposure",
        "severity": Severity.CRITICAL,
        "confidence": Confidence.CONFIRMED,
        "cwe_id": "CWE-538",
        "owasp_category": "A01:2021-Broken Access Control",
        "wstg_id": "WSTG-CONF-04",
        "content_regex": r"(?m)^ref:\s+refs/(?:heads|tags)/[a-zA-Z0-9_\-./]+|^[a-f0-9]{40}\s*$",
        "disallow_html": True,
        "description": (
            "The web server exposes the Git version control repository directory (/.git/HEAD). "
            "An attacker can reconstruct the entire application source code, commit history, "
            "configuration secrets, and internal repository branches."
        ),
        "remediation": "Configure the web server to deny all requests to the .git directory or remove it from the document root.",
    },
    {
        "path": "/.env",
        "rule_id": "SENSITIVE_ENV_EXPOSED",
        "title": "Exposed Environment Configuration File (/.env)",
        "category": "Information Disclosure",
        "severity": Severity.CRITICAL,
        "confidence": Confidence.CONFIRMED,
        "cwe_id": "CWE-552",
        "owasp_category": "A05:2021-Security Misconfiguration",
        "wstg_id": "WSTG-CONF-04",
        "content_regex": r"(?m)^(?:\s*#[^\r\n]*\r?\n)*(?:[A-Z0-9_]*(?:KEY|SECRET|PASSWORD|PASS|DB_|DATABASE_|PORT|APP_|TOKEN|URL)[A-Z0-9_]*\s*=\s*[^\r\n]+)",
        "disallow_html": True,
        "description": (
            "The environment configuration file (/.env) is publicly accessible. This file typically "
            "contains production secrets, database credentials, API keys, and cryptographic salts."
        ),
        "remediation": "Block access to all .env files in server configuration and store environment secrets outside the web document root.",
    },
    {
        "path": "/backup.sql",
        "rule_id": "SENSITIVE_BACKUP_EXPOSED",
        "title": "Exposed Database Backup File (/backup.sql)",
        "category": "Sensitive Data Exposure",
        "severity": Severity.HIGH,
        "confidence": Confidence.CONFIRMED,
        "cwe_id": "CWE-530",
        "owasp_category": "A05:2021-Security Misconfiguration",
        "wstg_id": "WSTG-CONF-04",
        "content_regex": r"(?i)(?:CREATE\s+TABLE|INSERT\s+INTO|--\s*MySQL\s+dump|PostgreSQL\s+database\s+dump)",
        "disallow_html": True,
        "description": "A database backup file is directly accessible, exposing table schemas, customer records, or administrative data.",
        "remediation": "Remove database backup and SQL dump files from public web directories immediately.",
    },
    {
        "path": "/robots.txt",
        "rule_id": "INFO_ROBOTS_TXT_DISCLOSURE",
        "title": "Robots.txt Discloses Sensitive Application Paths",
        "category": "Information Disclosure",
        "severity": Severity.LOW,
        "confidence": Confidence.CONFIRMED,
        "cwe_id": "CWE-200",
        "owasp_category": "A01:2021-Broken Access Control",
        "wstg_id": "WSTG-INFO-05",
        "content_regex": r"(?i)user-agent:\s*[^\r\n]+(?:\r?\n.*?)*?disallow:\s*(?:/admin|/private|/api|/backup|/secret)",
        "disallow_html": True,
        "description": "The robots.txt file discloses sensitive administrative, internal API, or private directories to unauthenticated users.",
        "remediation": "Ensure administrative and restricted directories enforce strong authentication and access controls rather than relying on robots.txt for security.",
    },
    {
        "path": "/web.config",
        "rule_id": "SENSITIVE_CONFIG_EXPOSED",
        "title": "Exposed ASP.NET Web Configuration (web.config)",
        "category": "Security Misconfiguration",
        "severity": Severity.HIGH,
        "confidence": Confidence.CONFIRMED,
        "cwe_id": "CWE-200",
        "owasp_category": "A05:2021-Security Misconfiguration",
        "wstg_id": "WSTG-CONF-04",
        "content_regex": r"(?i)<configuration(?:\s|>).*?<system\.web",
        "disallow_html": False,
        "description": "The ASP.NET web.config configuration file is exposed, disclosing internal connection strings, authentication modes, or handlers.",
        "remediation": "Configure IIS request filtering to deny access to .config files.",
    },
]


class SensitiveFilesAnalyzer(BaseAnalyzer):
    """
    Identifies publicly accessible sensitive files and configuration leaks.

    VERIFICATION INVARIANT:
    Never flags a finding based solely on HTTP status 200. Verifies actual response body
    patterns to prevent false positives from single-page applications (SPAs) or custom 404 pages.
    """

    def __init__(self, client: GuardedHttpClient | None = None) -> None:
        self.client = client

    @property
    def analyzer_id(self) -> str:
        return "sensitive_files"

    @property
    def name(self) -> str:
        return "Sensitive Files and Configuration Exposure Analyzer"

    def _is_html_fallback(self, response: GuardedResponse) -> bool:
        """Check if response is a custom HTML 404 or SPA catch-all fallback page."""
        ct = response.content_type.lower()
        if "text/html" in ct or "application/xhtml+xml" in ct:
            body_start = response.text[:200].lower()
            if "<!doctype html" in body_start or "<html" in body_start or "<head" in body_start:
                return True
        return False

    def verify_response_signature(
        self,
        definition: dict[str, Any],
        response: GuardedResponse,
    ) -> tuple[bool, str]:
        """
        Evaluate whether the HTTP response actually exposes the sensitive file.

        Returns (is_vulnerable, evidence_snippet).
        """
        if response.status_code != 200:
            return False, ""

        # Reject HTML fallbacks for files that should never be HTML (e.g. .git/HEAD, .env, .sql)
        if definition.get("disallow_html") and self._is_html_fallback(response):
            return False, ""

        pattern = definition["content_regex"]
        match = re.search(pattern, response.text)
        if match:
            snippet = match.group(0).strip()
            return True, sanitize_text_snippet(snippet)

        return False, ""

    def analyze(
        self,
        response: GuardedResponse,
        _endpoint: EndpointRecord | None = None,
    ) -> list[RawFinding]:
        """Passive inspection of crawled endpoints matching sensitive paths."""
        findings: list[RawFinding] = []
        parsed = urllib.parse.urlsplit(response.url)
        path = parsed.path

        for defn in SENSITIVE_PATH_DEFINITIONS:
            if path.rstrip("/").endswith(defn["path"]):
                is_vuln, snippet = self.verify_response_signature(defn, response)
                if is_vuln:
                    findings.append(
                        RawFinding(
                            rule_id=defn["rule_id"],
                            title=defn["title"],
                            description=defn["description"],
                            category=defn["category"],
                            severity=defn["severity"],
                            confidence=defn["confidence"],
                            affected_url=response.url,
                            evidence=f"Observed Content Signature: '{snippet}'",
                            detection_method=f"Response signature match on {defn['path']}",
                            reproduction_steps=f"curl -s -i \"{response.url}\"",
                            impact="Unauthorized disclosure of sensitive internal configurations or credentials.",
                            remediation=defn["remediation"],
                            cwe_id=defn["cwe_id"],
                            owasp_category=defn["owasp_category"],
                            wstg_id=defn["wstg_id"],
                            response_status=response.status_code,
                            method=response.method,
                        )
                    )

        return findings

    def probe_sensitive_paths(self, base_url: str) -> list[RawFinding]:
        """
        Politely probe curated sensitive paths against the target base URL.

        All requests pass through GuardedHttpClient and ScopeGuard.
        """
        if self.client is None:
            return []

        findings: list[RawFinding] = []
        clean_base = base_url.rstrip("/")

        for defn in SENSITIVE_PATH_DEFINITIONS:
            target_url = clean_base + defn["path"]
            try:
                # Gated by ScopeGuard and rate limiting in client
                resp = self.client.get(target_url)
                is_vuln, snippet = self.verify_response_signature(defn, resp)
                if is_vuln:
                    findings.append(
                        RawFinding(
                            rule_id=defn["rule_id"],
                            title=defn["title"],
                            description=defn["description"],
                            category=defn["category"],
                            severity=defn["severity"],
                            confidence=defn["confidence"],
                            affected_url=resp.url,
                            evidence=f"Observed Signature: '{snippet}'",
                            detection_method=f"Polite HTTP GET probe to {defn['path']}",
                            reproduction_steps=f"curl -s -i \"{resp.url}\"",
                            impact="Public accessibility of internal repository or configuration files.",
                            remediation=defn["remediation"],
                            cwe_id=defn["cwe_id"],
                            owasp_category=defn["owasp_category"],
                            wstg_id=defn["wstg_id"],
                            response_status=resp.status_code,
                            method=resp.method,
                        )
                    )
            except Exception as exc:
                logger.debug("Polite check to %s failed safely: %s", target_url, exc)

        return findings
