"""Analyzer detecting directory listing patterns in retrieved HTML pages."""

import re

from bountypilot.analyzers.base import BaseAnalyzer, RawFinding
from bountypilot.core.enums import Confidence, Severity
from bountypilot.crawler.models import EndpointRecord
from bountypilot.network.response import GuardedResponse

INDEX_OF_PATTERN = re.compile(r"<title>\s*Index of\s+/[^<]*</title>", re.IGNORECASE)
INDEX_H1_PATTERN = re.compile(r"<h1>\s*Index of\s+/[^<]*</h1>", re.IGNORECASE)
DIRECTORY_MARKERS = [
    "parent directory",
    "last modified",
    "[to parent directory]",
]


class DirectoryListingAnalyzer(BaseAnalyzer):
    """Passively detects directory listing indicators in already retrieved HTML responses."""

    @property
    def analyzer_id(self) -> str:
        return "passive.directory_listing"

    @property
    def name(self) -> str:
        return "Directory Listing Analyzer"

    def analyze(
        self,
        response: GuardedResponse,
        _endpoint: EndpointRecord | None = None,
    ) -> list[RawFinding]:
        findings: list[RawFinding] = []

        if response.status_code in (404, 410):
            return findings

        ct = response.content_type
        if not ("text/html" in ct or "application/xhtml+xml" in ct):
            return findings

        body = response.text
        has_title_match = bool(INDEX_OF_PATTERN.search(body))
        has_h1_match = bool(INDEX_H1_PATTERN.search(body))

        body_lower = body.lower()
        marker_count = sum(1 for marker in DIRECTORY_MARKERS if marker in body_lower)

        if (has_title_match or has_h1_match) and marker_count >= 1:
            findings.append(
                RawFinding(
                    rule_id="DIR_LISTING_ENABLED",
                    title="Directory Listing Enabled on Web Server",
                    description=(
                        "The web server returned an automatic directory index page displaying file and "
                        "folder contents. This exposes directory structure, backup files, and internal scripts."
                    ),
                    category="Information Disclosure",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    affected_url=response.url,
                    evidence=f"Page content matched directory listing indicators on HTTP {response.status_code}: 'Index of /' and directory table markers.",
                    detection_method="Passive regex and marker analysis of retrieved page HTML.",
                    reproduction_steps=f"Access {response.url} in a web browser and observe directory listing table.",
                    impact="Adversaries can browse directories, discover unlinked files, and locate source code or backup archives.",
                    remediation="Disable automatic directory indexing in web server configuration (e.g. 'Options -Indexes' in Apache, 'autoindex off' in Nginx).",
                    cwe_id="CWE-548",
                    heuristic_score=5.0,
                    response_status=response.status_code,
                    method=response.method,
                )
            )

        return findings
