"""Unit tests for Passive Subdomain Discovery and Scope Evaluation (Phase 2)."""

from unittest.mock import MagicMock

import pytest

from bountypilot.core.models import TargetDefinition
from bountypilot.recon.subdomains import PassiveSubdomainDiscovery
from bountypilot.scope.guard import ScopeGuard


@pytest.fixture
def subdomain_guard() -> ScopeGuard:
    target = TargetDefinition(
        raw_target="https://example.com",
        normalized_url="https://example.com/",
        scheme="https",
        hostname="example.com",
        port=443,
        allow_subdomains=True,
    )
    return ScopeGuard(target_url=target.normalized_url, allow_subdomains=True)


@pytest.fixture
def strict_no_subdomain_guard() -> ScopeGuard:
    target = TargetDefinition(
        raw_target="https://example.com",
        normalized_url="https://example.com/",
        scheme="https",
        hostname="example.com",
        port=443,
        allow_subdomains=False,
    )
    return ScopeGuard(target_url=target.normalized_url, allow_subdomains=False)


def test_subdomain_import_and_scope_evaluation(subdomain_guard: ScopeGuard) -> None:
    """Verify user hostname import normalizes input and evaluates scope."""
    engine = PassiveSubdomainDiscovery()

    raw_inputs = [
        "https://api.example.com:8443/docs",
        "*.dev.example.com",
        "  STATIC.EXAMPLE.COM  ",
        "https://unrelated-domain.com",
        "api.example.com",  # Duplicate
    ]

    assets = engine.import_user_hostnames(
        domain="example.com",
        hostnames=raw_inputs,
        engagement_id="eng_1",
        scope_guard=subdomain_guard,
    )

    hosts = {a.hostname: a for a in assets}
    assert "api.example.com" in hosts
    assert "dev.example.com" in hosts
    assert "static.example.com" in hosts
    assert "unrelated-domain.com" in hosts

    # Scope evaluation
    assert hosts["api.example.com"].is_in_scope is True
    assert hosts["dev.example.com"].is_in_scope is True
    assert hosts["unrelated-domain.com"].is_in_scope is False

    # All unverified
    for a in assets:
        assert a.verification_status == "unverified"


def test_subdomains_disallowed_when_policy_forbids(strict_no_subdomain_guard: ScopeGuard) -> None:
    """Verify subdomains are marked out of scope when target policy prohibits subdomains."""
    engine = PassiveSubdomainDiscovery()

    assets = engine.import_user_hostnames(
        domain="example.com",
        hostnames=["sub.example.com"],
        engagement_id="eng_1",
        scope_guard=strict_no_subdomain_guard,
    )

    assert len(assets) == 1
    assert assets[0].hostname == "sub.example.com"
    assert assets[0].is_in_scope is False
    assert "subdomains disabled" in assets[0].scope_reason.lower()


def test_crt_sh_response_parsing(subdomain_guard: ScopeGuard) -> None:
    """Verify parsing and deduplication of crt.sh Certificate Transparency JSON records."""
    engine = PassiveSubdomainDiscovery()

    mock_client = MagicMock()
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = [
        {"name_value": "app.example.com\nauth.example.com"},
        {"name_value": "*.billing.example.com"},
        {"name_value": "out-of-scope-corp.com"},
    ]
    mock_client.get.return_value = mock_resp

    assets = engine.discover_from_crt_sh(
        domain="example.com",
        engagement_id="eng_test",
        scope_guard=subdomain_guard,
        client=mock_client,
    )

    hostnames = {a.hostname for a in assets}
    assert "app.example.com" in hostnames
    assert "auth.example.com" in hostnames
    assert "billing.example.com" in hostnames
    # out-of-scope-corp.com does not end with example.com, so it is filtered out
    assert "out-of-scope-corp.com" not in hostnames

    for a in assets:
        assert a.source == "crt_sh"
        assert a.verification_status == "unverified"
        assert a.is_in_scope is True
