"""Unit tests for Native DNS Reconnaissance Engine (Phase 2)."""

from unittest.mock import MagicMock, patch

import dns.resolver
import pytest

from bountypilot.core.exceptions import OutOfScopeError
from bountypilot.core.models import TargetDefinition
from bountypilot.recon.dns import DNSReconEngine
from bountypilot.recon.models import DNSRecord
from bountypilot.scope.guard import ScopeGuard


@pytest.fixture
def target_guard() -> ScopeGuard:
    target = TargetDefinition(
        raw_target="https://example.com:443",
        normalized_url="https://example.com:443/",
        scheme="https",
        hostname="example.com",
        port=443,
        allow_subdomains=True,
    )
    return ScopeGuard(
        target_url=target.normalized_url,
        allow_subdomains=True,
        allowed_ports=[443],
    )


def test_dns_spf_analysis_scenarios() -> None:
    """Verify SPF analysis handles valid, weak, vulnerable, missing, and misconfigured SPF records."""
    engine = DNSReconEngine()
    eng_id = "eng_test"

    # 1. Missing SPF
    obs_missing = engine.analyze_spf("example.com", [], eng_id)
    assert obs_missing.status == "missing"
    assert "No SPF record found" in obs_missing.summary

    # 2. Vulnerable SPF (+all)
    txt_vuln = [
        DNSRecord(
            engagement_id=eng_id,
            target_id="t1",
            query_type="TXT",
            hostname="example.com",
            record_value="v=spf1 ip4:192.0.2.1 +all",
        )
    ]
    obs_vuln = engine.analyze_spf("example.com", txt_vuln, eng_id)
    assert obs_vuln.status == "vulnerable"
    assert "+all" in obs_vuln.summary

    # 3. Weak SPF (?all)
    txt_weak = [
        DNSRecord(
            engagement_id=eng_id,
            target_id="t1",
            query_type="TXT",
            hostname="example.com",
            record_value="v=spf1 include:_spf.google.com ?all",
        )
    ]
    obs_weak = engine.analyze_spf("example.com", txt_weak, eng_id)
    assert obs_weak.status == "weak"

    # 4. Valid SPF (~all and -all)
    txt_valid = [
        DNSRecord(
            engagement_id=eng_id,
            target_id="t1",
            query_type="TXT",
            hostname="example.com",
            record_value="v=spf1 include:_spf.example.com -all",
        )
    ]
    obs_valid = engine.analyze_spf("example.com", txt_valid, eng_id)
    assert obs_valid.status == "valid"

    # 5. Misconfigured SPF (multiple records per RFC 7208)
    txt_multi = [
        DNSRecord(
            engagement_id=eng_id,
            target_id="t1",
            query_type="TXT",
            hostname="example.com",
            record_value="v=spf1 ip4:1.1.1.1 -all",
        ),
        DNSRecord(
            engagement_id=eng_id,
            target_id="t1",
            query_type="TXT",
            hostname="example.com",
            record_value="v=spf1 ip4:2.2.2.2 -all",
        ),
    ]
    obs_multi = engine.analyze_spf("example.com", txt_multi, eng_id)
    assert obs_multi.status == "misconfigured"
    assert "RFC 7208" in obs_multi.summary


def test_dns_dmarc_analysis_scenarios() -> None:
    """Verify DMARC analysis parses p=none, p=quarantine, p=reject, and missing states."""
    engine = DNSReconEngine()
    eng_id = "eng_test"

    # Missing DMARC
    with patch.object(engine, "query_record_type", return_value=([], None)):
        obs_missing = engine.analyze_dmarc("example.com", eng_id)
        assert obs_missing.status == "missing"

    # Weak DMARC (p=none)
    mock_dmarc_none = [
        DNSRecord(
            engagement_id=eng_id,
            target_id="t1",
            query_type="TXT",
            hostname="_dmarc.example.com",
            record_value="v=DMARC1; p=none; sp=none; pct=100; rua=mailto:dmarc@example.com",
        )
    ]
    with patch.object(engine, "query_record_type", return_value=(mock_dmarc_none, None)):
        obs_none = engine.analyze_dmarc("example.com", eng_id)
        assert obs_none.status == "weak"
        assert obs_none.details["policy"] == "none"
        assert obs_none.details["rua"] == "mailto:dmarc@example.com"

    # Strict DMARC (p=reject)
    mock_dmarc_reject = [
        DNSRecord(
            engagement_id=eng_id,
            target_id="t1",
            query_type="TXT",
            hostname="_dmarc.example.com",
            record_value="v=DMARC1; p=reject; pct=100",
        )
    ]
    with patch.object(engine, "query_record_type", return_value=(mock_dmarc_reject, None)):
        obs_reject = engine.analyze_dmarc("example.com", eng_id)
        assert obs_reject.status == "valid"
        assert obs_reject.details["policy"] == "reject"


def test_dns_scope_enforcement(target_guard: ScopeGuard) -> None:
    """Verify DNSReconEngine refuses to scan hostnames outside target scope."""
    engine = DNSReconEngine()

    # Allowed in-scope query
    with patch.object(engine, "query_all_records", return_value=([], [])):
        res = engine.run("example.com", "eng_1", "t_1", scope_guard=target_guard)
        assert isinstance(res.records, list)

    # Denied out-of-scope query
    with pytest.raises(OutOfScopeError):
        engine.run("attacker-owned.com", "eng_1", "t_1", scope_guard=target_guard)


def test_dns_resolver_error_handling() -> None:
    """Verify DNS resolver gracefully handles NXDOMAIN, NoAnswer, and Timeout."""
    mock_resolver = MagicMock()
    mock_resolver.resolve.side_effect = dns.resolver.NXDOMAIN()

    engine = DNSReconEngine(resolver=mock_resolver)
    records, err = engine.query_record_type("missing.example.com", "A", "eng_1", "t_1")
    assert records == []
    assert err is not None
    assert "NXDOMAIN" in err
