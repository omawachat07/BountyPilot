"""Unit tests for AI Analysis, Triage, and Remediation Service."""

from bountypilot.ai.service import AIService
from bountypilot.findings.models import (
    Confidence,
    EvidenceItem,
    Finding,
    FindingStatus,
    Severity,
)


def _make_test_finding(
    rule_id: str = "SEC_HDR_NO_CSP",
    title: str = "Missing Content-Security-Policy",
    has_evidence: bool = True,
) -> Finding:
    evidence = (
        [EvidenceItem(url="http://127.0.0.1:3000/", snippet="HTTP/1.1 200 OK")]
        if has_evidence
        else []
    )
    return Finding(
        finding_id="BP-AI-TEST-001",
        engagement_id="eng_test_123",
        rule_id=rule_id,
        title=title,
        description="Missing defensive HTTP response header.",
        category="Security Headers",
        severity=Severity.MEDIUM,
        confidence=Confidence.LIKELY,
        affected_urls=["http://127.0.0.1:3000/"],
        evidence_items=evidence,
        detection_method="Security Headers Analyzer",
        reproduction_steps="curl -I http://127.0.0.1:3000/",
        impact="Reduced defense in depth against cross-site scripting.",
        remediation="Add Content-Security-Policy header.",
        status=FindingStatus.OPEN,
    )


def test_ai_service_analyze_finding_fallback() -> None:
    svc = AIService()
    finding = _make_test_finding()
    result = svc.analyze_finding(finding)
    assert result.finding_id == "BP-AI-TEST-001"
    assert len(result.safe_verification_steps) > 0
    assert len(result.remediation_recommendations) > 0


def test_ai_service_false_positive_assessment() -> None:
    svc = AIService()
    finding = _make_test_finding(has_evidence=False)
    fp_res = svc.assess_false_positive(finding)
    assert fp_res.finding_id == "BP-AI-TEST-001"
    assert fp_res.triage_verdict != ""
    assert len(fp_res.missing_evidence) > 0


def test_ai_service_generate_remediation() -> None:
    svc = AIService()
    finding = _make_test_finding()
    remed = svc.generate_remediation(finding)
    assert remed.finding_id == "BP-AI-TEST-001"
    assert "Nginx" in remed.framework_recommendations
    assert len(remed.configuration_steps) > 0


def test_ai_service_assess_priority() -> None:
    svc = AIService()
    finding = _make_test_finding()
    prio = svc.assess_priority(finding, asset_criticality="low")
    assert prio.finding_id == "BP-AI-TEST-001"
    assert prio.recommended_priority in ("Low", "Medium")


def test_ai_service_draft_summary() -> None:
    svc = AIService()
    summary = svc.draft_disclosure_report_summary(
        program_name="Test Bug Bounty",
        target_url="http://127.0.0.1:3000",
        findings_count=5,
        critical_count=1,
        high_count=2,
    )
    assert "Test Bug Bounty" in summary
    assert "ScopeGuard" in summary
