"""Unit tests for finding correlation, deduplication, and risk classification (M6)."""

from bountypilot.analyzers.base import RawFinding
from bountypilot.core.enums import Confidence, FindingStatus, Severity
from bountypilot.findings.correlator import (
    FindingCorrelator,
    generate_deterministic_finding_id,
)
from bountypilot.findings.models import Finding
from bountypilot.findings.scoring import calculate_heuristic_score


def test_deterministic_finding_id_stability() -> None:
    """Verify that deterministic finding ID generation is stable and reproducible."""
    id1 = generate_deterministic_finding_id("eng-100", "SEC_HDR_NO_CSP")
    id2 = generate_deterministic_finding_id("eng-100", "SEC_HDR_NO_CSP")
    id3 = generate_deterministic_finding_id("eng-200", "SEC_HDR_NO_CSP")

    assert id1 == id2
    assert id1 != id3
    assert id1.startswith("BP-")


def test_finding_deduplication_and_endpoint_aggregation() -> None:
    """Verify deduplication of multiple occurrences into a single finding with aggregated endpoints."""
    raw_findings = [
        RawFinding(
            rule_id="SEC_HDR_NO_CSP",
            title="Missing Content-Security-Policy",
            description="No CSP defined",
            category="Security Headers",
            severity=Severity.LOW,
            confidence=Confidence.CONFIRMED,
            affected_url="https://example.com/page1",
            evidence="CSP absent on /page1",
            detection_method="Passive headers",
            reproduction_steps="GET /page1",
            impact="Risk of script injection",
            remediation="Set CSP",
            cwe_id="CWE-693",
        ),
        RawFinding(
            rule_id="SEC_HDR_NO_CSP",
            title="Missing Content-Security-Policy",
            description="No CSP defined",
            category="Security Headers",
            severity=Severity.LOW,
            confidence=Confidence.CONFIRMED,
            affected_url="https://example.com/page2",
            evidence="CSP absent on /page2",
            detection_method="Passive headers",
            reproduction_steps="GET /page2",
            impact="Risk of script injection",
            remediation="Set CSP",
            cwe_id="CWE-693",
        ),
        RawFinding(
            rule_id="TRANS_CLEARTEXT_HTTP",
            title="Cleartext HTTP",
            description="Plain HTTP",
            category="Cryptography",
            severity=Severity.HIGH,
            confidence=Confidence.CONFIRMED,
            affected_url="http://example.com/login",
            evidence="Plain HTTP on /login",
            detection_method="Passive scheme",
            reproduction_steps="GET http://example.com/login",
            impact="Cleartext data transmission",
            remediation="Enforce HTTPS",
            cwe_id="CWE-319",
        ),
    ]

    consolidated = FindingCorrelator.correlate("eng-1", raw_findings)

    # 3 raw findings should produce 2 consolidated findings
    assert len(consolidated) == 2

    # High severity should be sorted first
    assert consolidated[0].rule_id == "TRANS_CLEARTEXT_HTTP"
    assert consolidated[0].severity == Severity.HIGH

    # Check deduplicated CSP finding
    csp_finding = next(f for f in consolidated if f.rule_id == "SEC_HDR_NO_CSP")
    assert len(csp_finding.affected_urls) == 2
    assert "https://example.com/page1" in csp_finding.affected_urls
    assert "https://example.com/page2" in csp_finding.affected_urls
    assert len(csp_finding.evidence_items) == 2


def test_heuristic_score_calculation() -> None:
    """Verify BountyPilot heuristic score logic and spread adjustments."""
    # Critical confirmed single endpoint: 9.5 * 1.0 = 9.5
    score_crit = calculate_heuristic_score(Severity.CRITICAL, Confidence.CONFIRMED, 1)
    assert score_crit == 9.5

    # High confirmed 3 endpoints: 7.5 * 1.0 + min(0.5, (3-1)*0.1) = 7.7
    score_high_spread = calculate_heuristic_score(Severity.HIGH, Confidence.CONFIRMED, 3)
    assert score_high_spread == 7.7

    # Low with manual verification: 2.5 * 0.80 = 2.0
    score_low_manual = calculate_heuristic_score(Severity.LOW, Confidence.MANUAL_VERIFICATION, 1)
    assert score_low_manual == 2.0


def test_finding_status_transitions() -> None:
    """Verify finding status updates and audit note retention."""
    finding = Finding(
        engagement_id="eng-1",
        rule_id="RULE_TEST",
        title="Test Finding",
        description="Desc",
        category="Test",
        severity=Severity.MEDIUM,
        confidence=Confidence.CONFIRMED,
        affected_urls=["https://example.com/test"],
        detection_method="Manual",
        reproduction_steps="Test",
        impact="Test",
        remediation="Test",
    )

    assert finding.status == FindingStatus.OPEN
    assert finding.status_notes is None

    # Transition to Accepted Risk
    finding.update_status(FindingStatus.ACCEPTED_RISK, notes="Risk accepted by client")
    assert finding.status == FindingStatus.ACCEPTED_RISK
    assert finding.status_notes == "Risk accepted by client"

    # Transition to Resolved
    finding.update_status(FindingStatus.RESOLVED, notes="Patched in release v2.0")
    assert finding.status == FindingStatus.RESOLVED
    assert finding.status_notes == "Patched in release v2.0"
