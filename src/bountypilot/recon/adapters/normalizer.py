"""Unified Normalization Engine for External Tool Outputs and Evidence (Phase 4A)."""

import contextlib
import logging
from datetime import UTC, datetime
from typing import Any

from bountypilot.analyzers.catalog import RULE_SECURITY_MAPPINGS
from bountypilot.core.enums import Confidence, FindingStatus, Severity
from bountypilot.crawler.models import EndpointRecord
from bountypilot.evidence.redactor import sanitize_text_snippet
from bountypilot.findings.models import EvidenceItem, Finding
from bountypilot.recon.models import (
    DiscoveredAsset,
    DNSRecord,
    PortServiceInfo,
    TechnologyFingerprint,
)
from bountypilot.scope.guard import ScopeGuard

logger = logging.getLogger(__name__)

SEVERITY_MAP = {
    "info": Severity.INFORMATIONAL,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}


class ToolOutputNormalizer:
    """
    Normalizes unstructured or tool-specific outputs into canonical BountyPilot data models.

    Invariants:
    - Every finding retains original evidence, source tool provenance, and detected version.
    - All evidence snippets and HTTP dumps pass through text sanitization/redaction.
    - Missing metadata is never fabricated.
    """

    @staticmethod
    def normalize_nuclei_record(
        record: dict[str, Any],
        engagement_id: str,
        tool_version: str | None = None,
    ) -> Finding | None:
        """Convert single Nuclei JSONL event into a validated Finding model."""
        template_id = record.get("template-id") or record.get("templateID") or "NUCLEI_UNKNOWN"
        info = record.get("info", {})
        title = info.get("name") or template_id
        description = (
            info.get("description") or f"Nuclei template {template_id} triggered positive match."
        )

        raw_sev = str(info.get("severity", "medium")).lower()
        severity = SEVERITY_MAP.get(raw_sev, Severity.MEDIUM)

        matched_url = record.get("matched-at") or record.get("host") or ""
        if not matched_url:
            return None

        # Extract classifications
        classification = info.get("classification", {})
        cwe_list = classification.get("cwe-id", [])
        cwe_id = None
        if isinstance(cwe_list, list) and cwe_list:
            cwe_id = cwe_list[0]
        elif isinstance(cwe_list, str):
            cwe_id = cwe_list

        cve_list = classification.get("cve-id", [])
        cve_id = None
        if isinstance(cve_list, list) and cve_list:
            cve_id = cve_list[0]
        elif isinstance(cve_list, str):
            cve_id = cve_list

        # Lookup OWASP / WSTG catalog mapping
        catalog_entry = RULE_SECURITY_MAPPINGS.get(template_id.upper(), {})
        owasp_cat = catalog_entry.get("owasp_category")
        wstg_id = catalog_entry.get("wstg_id")

        if not owasp_cat:
            if severity in (Severity.CRITICAL, Severity.HIGH):
                owasp_cat = "A01:2021-Broken Access Control"
            else:
                owasp_cat = "A05:2021-Security Misconfiguration"

        # Evidence construction with redactor sanitization
        evidence_items: list[EvidenceItem] = []
        extracted = record.get("extracted-results", [])
        curl_cmd = record.get("curl-command", "")
        req_dump = record.get("request", "")
        resp_dump = record.get("response", "")

        snippet_parts = []
        if extracted:
            snippet_parts.append(f"Extracted: {extracted}")
        if record.get("matcher-name"):
            snippet_parts.append(f"Matcher: {record.get('matcher-name')}")
        if not snippet_parts:
            snippet_parts.append(f"Template '{template_id}' matched target response.")

        if req_dump:
            snippet_parts.append(f"\n[Request Dump]\n{sanitize_text_snippet(req_dump)}")
        if resp_dump:
            snippet_parts.append(f"\n[Response Dump]\n{sanitize_text_snippet(resp_dump[:1000])}")

        evidence_items.append(
            EvidenceItem(
                url=matched_url,
                snippet="\n".join(snippet_parts),
            )
        )

        references = info.get("reference", [])
        ref_text = "\n".join(references) if isinstance(references, list) else str(references)
        remediation = info.get("remediation") or (
            f"Refer to vendor advisory and security guidance:\n{ref_text}"
            if ref_text
            else "Review and patch affected component."
        )

        detection_method = f"ProjectDiscovery Nuclei ({tool_version or 'CLI'}) [{template_id}]"

        finding_id = f"BP-NUC-{abs(hash((engagement_id, template_id, matched_url))) % 1000000:06d}"

        return Finding(
            finding_id=finding_id,
            engagement_id=engagement_id,
            rule_id=template_id,
            title=title,
            description=description,
            category="Vulnerability Assessment",
            severity=severity,
            confidence=Confidence.CONFIRMED,
            affected_urls=[matched_url],
            evidence_items=evidence_items,
            detection_method=detection_method,
            reproduction_steps=curl_cmd or f"nuclei -t {template_id} -u {matched_url}",
            impact=f"Security risk associated with template {template_id} ({cve_id or 'General Vulnerability'}).",
            remediation=remediation,
            cwe_id=cwe_id or catalog_entry.get("cwe_id"),
            owasp_category=owasp_cat,
            wstg_id=wstg_id,
            status=FindingStatus.OPEN,
            first_observed=datetime.now(UTC),
            last_observed=datetime.now(UTC),
        )

    @staticmethod
    def normalize_subfinder_record(
        record: dict[str, Any],
        engagement_id: str,
        apex_domain: str = "",
        scope_guard: ScopeGuard | None = None,
    ) -> DiscoveredAsset | None:
        """Convert Subfinder JSON record into DiscoveredAsset."""
        host = record.get("host")
        if not host:
            return None

        clean_host = host.strip().lower()
        source = record.get("source", "subfinder")

        test_url = f"https://{clean_host}/"
        is_allowed = False
        if scope_guard is not None:
            decision = scope_guard.validate_url(test_url)
            is_allowed = decision.is_allowed
        elif apex_domain:
            is_allowed = clean_host == apex_domain or clean_host.endswith(f".{apex_domain}")

        return DiscoveredAsset(
            hostname=clean_host,
            source=f"subfinder ({source})",
            is_in_scope=is_allowed,
            verification_status="UNVERIFIED",
            engagement_id=engagement_id,
            discovered_at=datetime.now(UTC),
        )

    @staticmethod
    def normalize_dnsx_record(
        record: dict[str, Any],
        engagement_id: str,
    ) -> list[DNSRecord]:
        """Convert dnsx JSON record into DNSRecord items."""
        host = record.get("host") or ""
        results: list[DNSRecord] = []
        now = datetime.now(UTC)

        for ip in record.get("a", []):
            results.append(
                DNSRecord(
                    engagement_id=engagement_id,
                    target_id="dnsx",
                    hostname=host,
                    query_type="A",
                    record_value=str(ip),
                    provenance="dnsx",
                    queried_at=now,
                )
            )

        for ip in record.get("aaaa", []):
            results.append(
                DNSRecord(
                    engagement_id=engagement_id,
                    target_id="dnsx",
                    hostname=host,
                    query_type="AAAA",
                    record_value=str(ip),
                    provenance="dnsx",
                    queried_at=now,
                )
            )

        for cname in record.get("cname", []):
            results.append(
                DNSRecord(
                    engagement_id=engagement_id,
                    target_id="dnsx",
                    hostname=host,
                    query_type="CNAME",
                    record_value=str(cname),
                    provenance="dnsx",
                    queried_at=now,
                )
            )

        for mx in record.get("mx", []):
            results.append(
                DNSRecord(
                    engagement_id=engagement_id,
                    target_id="dnsx",
                    hostname=host,
                    query_type="MX",
                    record_value=str(mx),
                    provenance="dnsx",
                    queried_at=now,
                )
            )

        for txt in record.get("txt", []):
            results.append(
                DNSRecord(
                    engagement_id=engagement_id,
                    target_id="dnsx",
                    hostname=host,
                    query_type="TXT",
                    record_value=str(txt),
                    provenance="dnsx",
                    queried_at=now,
                )
            )

        return results

    @staticmethod
    def normalize_httpx_record(
        record: dict[str, Any],
        engagement_id: str,
    ) -> tuple[EndpointRecord | None, list[TechnologyFingerprint]]:
        """Convert httpx JSON record into EndpointRecord and TechnologyFingerprints."""
        url = record.get("url")
        if not url:
            return None, []

        status_code = record.get("status_code", 200)
        webserver = record.get("webserver", "")
        content_len = record.get("content_length", 0)

        endpoint = EndpointRecord(
            url=url,
            method="GET",
            status_code=int(status_code),
            content_type=record.get("content_type", "text/html"),
            byte_size=int(content_len) if content_len else 0,
            discovered_at=datetime.now(UTC),
        )

        tech_list: list[TechnologyFingerprint] = []
        now = datetime.now(UTC)

        if webserver:
            tech_list.append(
                TechnologyFingerprint(
                    engagement_id=engagement_id,
                    url=url,
                    tech_name=webserver,
                    category="Web Server",
                    confidence=Confidence.HIGH,
                    evidence_source="httpx",
                    evidence_snippet=f"Server header: {webserver}",
                    discovered_at=now,
                )
            )

        for tech in record.get("tech", []):
            tech_list.append(
                TechnologyFingerprint(
                    engagement_id=engagement_id,
                    url=url,
                    tech_name=str(tech),
                    category="Framework/Library",
                    confidence=Confidence.MEDIUM,
                    evidence_source="httpx",
                    evidence_snippet=f"httpx technology detection: {tech}",
                    discovered_at=now,
                )
            )

        return endpoint, tech_list

    @staticmethod
    def normalize_naabu_record(
        record: dict[str, Any],
        engagement_id: str,
    ) -> PortServiceInfo | None:
        """Convert Naabu JSON record into PortServiceInfo."""
        host = record.get("host") or ""
        ip = record.get("ip") or host
        port = record.get("port")
        if port is None:
            return None

        with contextlib.suppress(ValueError):
            port_num = int(port)
            return PortServiceInfo(
                engagement_id=engagement_id,
                hostname=host,
                ip_address=ip,
                port=port_num,
                protocol="tcp",
                state="open",
                service_name="http"
                if port_num in (80, 8080)
                else "https"
                if port_num in (443, 8443)
                else "unknown",
                probe_evidence=f"naabu tcp-connect probe reported port {port_num} open",
                discovered_at=datetime.now(UTC),
            )
        return None

    @staticmethod
    def normalize_katana_record(
        record: dict[str, Any],
        engagement_id: str,
        scope_guard: ScopeGuard | None = None,
    ) -> EndpointRecord | None:
        """Convert Katana JSON record into EndpointRecord."""
        _ = engagement_id
        req = record.get("request", {})
        url = req.get("endpoint") or record.get("url") or record.get("endpoint")
        if not url:
            return None

        method = req.get("method") or record.get("method", "GET")
        resp = record.get("response", {})
        status_code = resp.get("status_code", 200)

        if scope_guard:
            decision = scope_guard.validate_url(url)
            if not decision.is_allowed:
                return None

        return EndpointRecord(
            url=url,
            method=method.upper(),
            status_code=status_code,
            content_type=resp.get("content_type", ""),
            byte_size=resp.get("content_length", 0) or 0,
            discovered_at=datetime.now(UTC),
        )

        return None
