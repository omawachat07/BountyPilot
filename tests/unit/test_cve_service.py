"""Unit tests for CVE Intelligence Service."""

from bountypilot.cve.service import CveIntelligenceService
from bountypilot.findings.models import Confidence, Severity


def test_cve_service_valid_syntax() -> None:
    svc = CveIntelligenceService()
    assert svc.is_valid_cve_id("CVE-2021-44228") is True
    assert svc.is_valid_cve_id("cve-2022-22965") is True
    assert svc.is_valid_cve_id("INVALID-1234") is False
    assert svc.is_valid_cve_id("CVE-202") is False


def test_cve_service_curated_lookup() -> None:
    svc = CveIntelligenceService()
    rec = svc.get_cve_record("CVE-2021-44228")
    assert rec is not None
    assert rec.cve_id == "CVE-2021-44228"
    assert rec.cvss_score == 10.0
    assert rec.severity == Severity.CRITICAL
    assert "Log4Shell" in rec.title


def test_cve_service_banner_only_never_confirmed() -> None:
    """Invariant: Version banner alone MUST NOT confirm a CVE."""
    svc = CveIntelligenceService()
    result = svc.assess_cve_match(
        "CVE-2021-44228",
        version_banner="Apache-Coyote/1.1 log4j 2.14.1",
        endpoint_url="http://127.0.0.1:3000/api",
        template_verified=False,
    )
    assert result.confidence == Confidence.INFORMATIONAL
    assert result.is_verified_on_endpoint is False
    assert result.requires_corroboration is True
    assert "cannot be classified as CONFIRMED" in result.assessment_notes


def test_cve_service_active_evidence_confirms() -> None:
    """Active template or behavioral proof confirms a CVE."""
    svc = CveIntelligenceService()
    result = svc.assess_cve_match(
        "CVE-2021-44228",
        endpoint_url="http://127.0.0.1:3000/login",
        corroborating_evidence="JNDI lookup callback response payload confirmed.",
        template_verified=True,
    )
    assert result.confidence == Confidence.CONFIRMED
    assert result.is_verified_on_endpoint is True
    assert result.requires_corroboration is False
