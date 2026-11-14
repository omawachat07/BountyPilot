"""Burp Suite and external tool interoperability package."""

from bountypilot.interop.burp import (
    export_findings_to_burp_xml,
    export_findings_to_json,
    parse_burp_items_xml,
    parse_burp_xml_issues,
)

__all__ = [
    "export_findings_to_burp_xml",
    "export_findings_to_json",
    "parse_burp_items_xml",
    "parse_burp_xml_issues",
]
