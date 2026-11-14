"""Unit tests for Burp Suite Interoperability."""

from bountypilot.findings.models import (
    Confidence,
    EvidenceItem,
    Finding,
    FindingStatus,
    Severity,
)
from bountypilot.interop.burp import (
    export_findings_to_burp_xml,
    export_findings_to_json,
    parse_burp_items_xml,
    parse_burp_xml_issues,
)

SAMPLE_BURP_ISSUES_XML = """<?xml version="1.0" encoding="UTF-8"?>
<issues burpVersion="2024.1" exportTime="Wed Nov 14 12:00:00 UTC 2026">
  <issue>
    <serialNumber>123456</serialNumber>
    <type>1048576</type>
    <name>Cross-site scripting (reflected)</name>
    <host ip="127.0.0.1">http://127.0.0.1:3000</host>
    <path>/rest/products/search?q=test</path>
    <location>http://127.0.0.1:3000/rest/products/search?q=test</location>
    <severity>High</severity>
    <confidence>Certain</confidence>
    <issueBackground>Reflected XSS occurs when user input is included in response.</issueBackground>
    <issueDetail>The value of parameter q was reflected without sanitization.</issueDetail>
    <remediationBackground>Context-aware output encoding should be applied.</remediationBackground>
    <requestresponse>
      <request base64="false">GET /rest/products/search?q=test HTTP/1.1</request>
      <response base64="false">HTTP/1.1 200 OK\r\n\r\n&lt;b&gt;test&lt;/b&gt;</response>
    </requestresponse>
  </issue>
</issues>
"""

SAMPLE_BURP_ITEMS_XML = """<?xml version="1.0" encoding="UTF-8"?>
<items burpVersion="2024.1" exportTime="Wed Nov 14 12:00:00 UTC 2026">
  <item>
    <time>Wed Nov 14 11:59:00 UTC 2026</time>
    <url>http://127.0.0.1:3000/api/users</url>
    <host ip="127.0.0.1">127.0.0.1</host>
    <port>3000</port>
    <protocol>http</protocol>
    <method>GET</method>
    <path>/api/users</path>
    <status>200</status>
    <responselength>452</responselength>
  </item>
  <item>
    <time>Wed Nov 14 11:59:05 UTC 2026</time>
    <url>http://127.0.0.1:3000/api/Basket/1</url>
    <host ip="127.0.0.1">127.0.0.1</host>
    <port>3000</port>
    <protocol>http</protocol>
    <method>GET</method>
    <path>/api/Basket/1</path>
    <status>200</status>
    <responselength>128</responselength>
  </item>
</items>
"""


def test_parse_burp_xml_issues() -> None:
    findings = parse_burp_xml_issues(SAMPLE_BURP_ISSUES_XML, "eng_test_123")
    assert len(findings) == 1
    f = findings[0]
    assert f.title == "Cross-site scripting (reflected)"
    assert f.severity == Severity.HIGH
    assert f.confidence == Confidence.CONFIRMED
    assert "The value of parameter q" in f.description
    assert len(f.evidence_items) > 0
    assert "Burp Request" in f.evidence_items[0].snippet


def test_parse_burp_items_xml() -> None:
    endpoints = parse_burp_items_xml(SAMPLE_BURP_ITEMS_XML)
    assert len(endpoints) == 2
    assert endpoints[0]["url"] == "http://127.0.0.1:3000/api/users"
    assert endpoints[0]["method"] == "GET"
    assert endpoints[0]["status_code"] == 200
    assert endpoints[1]["url"] == "http://127.0.0.1:3000/api/Basket/1"


def test_export_findings_to_burp_xml() -> None:
    finding = Finding(
        finding_id="BP-TEST-001",
        engagement_id="eng_test_123",
        rule_id="BP-INJ-001",
        title="SQL Syntax Error Disclosed",
        description="Detailed test description",
        category="Injection",
        severity=Severity.HIGH,
        confidence=Confidence.CONFIRMED,
        affected_urls=["http://127.0.0.1:3000/api/search"],
        evidence_items=[
            EvidenceItem(url="http://127.0.0.1:3000/api/search", snippet="SELECT * FROM users")
        ],
        detection_method="Native Engine",
        reproduction_steps="GET /api/search?id='",
        impact="Database data exposure",
        remediation="Use parameterized queries",
        status=FindingStatus.OPEN,
    )
    xml_output = export_findings_to_burp_xml([finding])
    assert "<?xml version=" in xml_output
    assert "<issues burpVersion=" in xml_output
    assert "<name>SQL Syntax Error Disclosed</name>" in xml_output
    assert "<severity>High</severity>" in xml_output


def test_export_findings_to_json() -> None:
    finding = Finding(
        finding_id="BP-TEST-002",
        engagement_id="eng_test_123",
        rule_id="BP-LOGIC-001",
        title="Client Supplied Monetary Parameter",
        description="Price manipulation risk",
        category="Business Logic",
        severity=Severity.MEDIUM,
        confidence=Confidence.LIKELY,
        affected_urls=["http://127.0.0.1:3000/checkout"],
        evidence_items=[],
        detection_method="Native Engine",
        reproduction_steps="Tamper price parameter",
        impact="Financial discrepancy",
        remediation="Enforce server-side pricing",
        status=FindingStatus.OPEN,
    )
    json_output = export_findings_to_json([finding])
    assert len(json_output) == 1
    assert json_output[0]["finding_id"] == "BP-TEST-002"
    assert json_output[0]["severity"] == "Medium"
    assert json_output[0]["category"] == "Business Logic"
