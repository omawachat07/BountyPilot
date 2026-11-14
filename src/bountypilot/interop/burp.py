"""Burp Suite Interoperability Module.

Supports:
1. Importing Burp Scanner XML issue reports into BountyPilot Finding models.
2. Importing Burp Proxy HTTP history XML items into endpoint inventory.
3. Exporting BountyPilot findings to Burp-compatible XML and JSON formats.
"""

from __future__ import annotations

import base64
import html
import logging
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from typing import Any
from xml.sax.saxutils import escape

from bountypilot.core.enums import Confidence, FindingStatus, Severity
from bountypilot.evidence.redactor import sanitize_text_snippet
from bountypilot.findings.models import EvidenceItem, Finding

logger = logging.getLogger(__name__)

SEVERITY_MAP: dict[str, Severity] = {
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "information": Severity.INFORMATIONAL,
    "info": Severity.INFORMATIONAL,
}

CONFIDENCE_MAP: dict[str, Confidence] = {
    "certain": Confidence.CONFIRMED,
    "firm": Confidence.LIKELY,
    "tentative": Confidence.INFORMATIONAL,
}


def _clean_text(elem: ET.Element | None) -> str:
    if elem is None or elem.text is None:
        return ""
    # Strip HTML tags if present in background text
    text = elem.text.strip()
    return html.unescape(text)


def _decode_body(elem: ET.Element | None) -> str:
    if elem is None or elem.text is None:
        return ""
    content = elem.text.strip()
    if elem.attrib.get("base64") == "true":
        try:
            return base64.b64decode(content).decode("utf-8", errors="replace")
        except Exception:
            return content
    return content


def parse_burp_xml_issues(xml_content: str, engagement_id: str) -> list[Finding]:
    """
    Parse Burp Suite Scanner XML export into BountyPilot Finding models.
    """
    findings: list[Finding] = []
    if not xml_content.strip():
        return findings

    try:
        root = ET.fromstring(xml_content)
    except ET.ParseError as exc:
        logger.error("Failed to parse Burp XML: %s", exc)
        raise ValueError(f"Invalid XML format: {exc}") from exc

    issues = root.findall(".//issue")
    for idx, issue in enumerate(issues, start=1):
        name = _clean_text(issue.find("name")) or "Imported Burp Issue"
        host = _clean_text(issue.find("host"))
        path = _clean_text(issue.find("path"))
        location = _clean_text(issue.find("location"))
        severity_str = _clean_text(issue.find("severity")).lower()
        confidence_str = _clean_text(issue.find("confidence")).lower()
        issue_background = _clean_text(issue.find("issueBackground"))
        issue_detail = _clean_text(issue.find("issueDetail"))
        remediation_background = _clean_text(issue.find("remediationBackground"))
        remediation_detail = _clean_text(issue.find("remediationDetail"))
        type_code = _clean_text(issue.find("type"))

        severity = SEVERITY_MAP.get(severity_str, Severity.MEDIUM)
        confidence = CONFIDENCE_MAP.get(confidence_str, Confidence.LIKELY)

        full_url = location if location.startswith("http") else f"{host}{path}"
        if not full_url.startswith("http") and host:
            protocol = "https" if ":443" in host else "http"
            full_url = f"{protocol}://{host}{path}"

        description = (
            issue_detail or issue_background or f"Burp Suite reported {name} on {full_url}."
        )
        remediation = (
            remediation_detail
            or remediation_background
            or "Follow standard secure coding practices and remediation guidance for this vulnerability type."
        )

        # Extract request/response evidence
        evidence_items: list[EvidenceItem] = []
        for rr in issue.findall(".//requestresponse"):
            req_elem = rr.find("request")
            resp_elem = rr.find("response")
            req_text = _decode_body(req_elem)
            resp_text = _decode_body(resp_elem)

            snippet_parts = []
            if req_text:
                snippet_parts.append(f"[Burp Request]\n{sanitize_text_snippet(req_text[:1200])}")
            if resp_text:
                snippet_parts.append(f"[Burp Response]\n{sanitize_text_snippet(resp_text[:1200])}")

            if snippet_parts:
                evidence_items.append(
                    EvidenceItem(
                        url=full_url,
                        snippet="\n".join(snippet_parts),
                    )
                )

        if not evidence_items:
            evidence_items.append(
                EvidenceItem(
                    url=full_url,
                    snippet=f"Imported from Burp Scanner. Location: {location or path}",
                )
            )

        rule_id = f"BURP-{type_code}" if type_code else f"BURP-{abs(hash(name)) % 10000:04d}"
        finding_id = f"BP-BURP-{abs(hash((engagement_id, name, full_url, idx))) % 1000000:06d}"

        finding = Finding(
            finding_id=finding_id,
            engagement_id=engagement_id,
            rule_id=rule_id,
            title=name,
            description=description,
            category="Imported Burp Finding",
            severity=severity,
            confidence=confidence,
            affected_urls=[full_url] if full_url else [],
            evidence_items=evidence_items,
            detection_method="Burp Suite Scanner XML Import",
            reproduction_steps=f"Review Burp Suite Scanner issue telemetry for {name} on {full_url}",
            impact="Identified by Burp Suite Scanner security evaluation.",
            remediation=remediation,
            cwe_id="CWE-699",
            owasp_category="A05:2021-Security Misconfiguration",
            wstg_id="WSTG-INFO-01",
            status=FindingStatus.OPEN,
            first_observed=datetime.now(UTC),
            last_observed=datetime.now(UTC),
        )
        findings.append(finding)

    return findings


def parse_burp_items_xml(xml_content: str) -> list[dict[str, Any]]:
    """
    Parse Burp Suite HTTP proxy history XML (<items><item>...</items>) into endpoint records.
    """
    endpoints: list[dict[str, Any]] = []
    if not xml_content.strip():
        return endpoints

    try:
        root = ET.fromstring(xml_content)
    except ET.ParseError as exc:
        logger.error("Failed to parse Burp items XML: %s", exc)
        raise ValueError(f"Invalid XML format: {exc}") from exc

    for item in root.findall(".//item"):
        url = _clean_text(item.find("url"))
        host = _clean_text(item.find("host"))
        port_text = _clean_text(item.find("port"))
        protocol = _clean_text(item.find("protocol"))
        method = _clean_text(item.find("method")) or "GET"
        path = _clean_text(item.find("path"))
        status_text = _clean_text(item.find("status"))
        status_code = int(status_text) if status_text.isdigit() else 200

        if not url and host and path:
            proto = protocol or "https"
            port_part = f":{port_text}" if port_text and port_text not in ("80", "443") else ""
            url = f"{proto}://{host}{port_part}{path}"

        if url:
            endpoints.append(
                {
                    "url": url,
                    "host": host,
                    "method": method.upper(),
                    "path": path or "/",
                    "status_code": status_code,
                    "source": "burp_traffic_import",
                }
            )

    return endpoints


def export_findings_to_burp_xml(findings: list[Finding]) -> str:
    """
    Export BountyPilot findings to Burp-compatible XML issue export.
    """
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        f'<issues burpVersion="BountyPilot-2.0.0" exportTime="{datetime.now(UTC).strftime("%a %b %d %H:%M:%S UTC %Y")}">',
    ]

    for finding in findings:
        target_url = finding.affected_urls[0] if finding.affected_urls else "http://target.local/"
        lines.append("  <issue>")
        lines.append(f"    <serialNumber>{escape(finding.finding_id)}</serialNumber>")
        lines.append(f"    <type>{escape(finding.rule_id)}</type>")
        lines.append(f"    <name>{escape(finding.title)}</name>")
        lines.append(f'    <host ip="127.0.0.1">{escape(target_url)}</host>')
        lines.append(f"    <path>{escape(target_url)}</path>")
        lines.append(f"    <location>{escape(target_url)}</location>")
        lines.append(f"    <severity>{escape(finding.severity.value.capitalize())}</severity>")
        lines.append(
            f"    <confidence>{escape('Certain' if finding.confidence == Confidence.CONFIRMED else 'Firm')}</confidence>"
        )
        lines.append(f"    <issueBackground>{escape(finding.description)}</issueBackground>")
        lines.append(
            f"    <remediationBackground>{escape(finding.remediation or '')}</remediationBackground>"
        )

        if finding.evidence_items:
            lines.append("    <requestresponse>")
            lines.append(
                f'      <response base64="false">{escape(finding.evidence_items[0].snippet)}</response>'
            )
            lines.append("    </requestresponse>")

        lines.append("  </issue>")

    lines.append("</issues>")
    return "\n".join(lines)


def export_findings_to_json(findings: list[Finding]) -> list[dict[str, Any]]:
    """
    Export BountyPilot findings to structured JSON defect format.
    """
    return [
        {
            "finding_id": f.finding_id,
            "title": f.title,
            "rule_id": f.rule_id,
            "severity": f.severity.value,
            "confidence": f.confidence.value,
            "category": f.category,
            "cwe_id": f.cwe_id,
            "owasp_category": f.owasp_category,
            "wstg_id": f.wstg_id,
            "affected_urls": f.affected_urls,
            "description": f.description,
            "impact": f.impact,
            "remediation": f.remediation,
            "detection_method": f.detection_method,
            "status": f.status.value,
            "first_observed": f.first_observed.isoformat() if f.first_observed else None,
            "last_observed": f.last_observed.isoformat() if f.last_observed else None,
            "evidence": [{"url": item.url, "snippet": item.snippet} for item in f.evidence_items],
        }
        for f in findings
    ]
