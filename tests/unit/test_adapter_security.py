"""Unit tests for AdapterSecurityEnforcer and network controls (Phase 4A)."""

import pytest

from bountypilot.core.enums import AssessmentStatus
from bountypilot.core.exceptions import (
    AuthorizationError,
    ProhibitedPortError,
    ScopeError,
    SSRFProtectionError,
)
from bountypilot.core.models import AuthorizationRecord, TargetDefinition
from bountypilot.engagements.models import Engagement
from bountypilot.recon.adapters.security import AdapterSecurityEnforcer
from bountypilot.scope.guard import ScopeGuard
from bountypilot.scope.resolver import MockDNSResolver


def _create_engagement(
    is_authorized: bool = True,
    allow_private: bool = False,
    hostname: str = "target.local",
    allowed_ports: list[int] | None = None,
) -> tuple[Engagement, ScopeGuard]:
    target = TargetDefinition(
        raw_target=f"https://{hostname}:443",
        normalized_url=f"https://{hostname}:443/",
        scheme="https",
        hostname=hostname,
        port=443,
        allow_subdomains=False,
        allow_private_network=allow_private,
        allowed_ports=allowed_ports or [443, 8443],
    )
    auth = (
        AuthorizationRecord(
            analyst_name="Test Analyst",
            target_summary=f"https://{hostname}:443/",
        )
        if is_authorized
        else None
    )

    eng = Engagement(
        name="Security Test Engagement",
        target_definition=target,
        authorization=auth,
        status=AssessmentStatus.COMPLETED if is_authorized else AssessmentStatus.PENDING,
    )

    mock_dns = MockDNSResolver(
        {
            "target.local": ["93.184.216.34"],
            "private.local": ["192.168.1.50"],
            "metadata.local": ["169.254.169.254"],
        }
    )

    guard = ScopeGuard(
        target_url=target.normalized_url,
        allow_subdomains=target.allow_subdomains,
        allow_private_network=target.allow_private_network,
        allowed_ports=target.allowed_ports,
        dns_resolver=mock_dns,
    )

    return eng, guard


def test_unauthorized_engagement_rejected() -> None:
    eng, guard = _create_engagement(is_authorized=False)
    with pytest.raises(AuthorizationError) as exc_info:
        AdapterSecurityEnforcer.validate_adapter_execution(
            engagement=eng,
            target_input="https://target.local/",
            scope_guard=guard,
        )
    assert "not been explicitly authorized" in str(exc_info.value)


def test_out_of_scope_target_rejected() -> None:
    eng, guard = _create_engagement(is_authorized=True)
    with pytest.raises(ScopeError) as exc_info:
        AdapterSecurityEnforcer.validate_adapter_execution(
            engagement=eng,
            target_input="https://evil-unauthorized.com/",
            scope_guard=guard,
        )
    assert "violates authorized scope boundary" in str(exc_info.value)


def test_cloud_metadata_hostname_rejected() -> None:
    eng, guard = _create_engagement(is_authorized=True)
    with pytest.raises(SSRFProtectionError) as exc_info:
        AdapterSecurityEnforcer.validate_adapter_execution(
            engagement=eng,
            target_input="http://169.254.169.254/latest/meta-data/",
            scope_guard=guard,
        )
    assert "cloud metadata" in str(exc_info.value)


def test_private_network_ip_blocked_without_permission() -> None:
    eng, guard = _create_engagement(
        is_authorized=True, allow_private=False, hostname="private.local"
    )
    with pytest.raises(SSRFProtectionError) as exc_info:
        AdapterSecurityEnforcer.validate_adapter_execution(
            engagement=eng,
            target_input="https://private.local/",
            scope_guard=guard,
        )
    assert "private" in str(exc_info.value).lower()


def test_private_network_ip_allowed_with_explicit_permission() -> None:
    eng, guard = _create_engagement(
        is_authorized=True, allow_private=True, hostname="private.local"
    )
    decision = AdapterSecurityEnforcer.validate_adapter_execution(
        engagement=eng,
        target_input="https://private.local/",
        scope_guard=guard,
    )
    assert decision.is_allowed is True


def test_unauthorized_port_rejected() -> None:
    eng, guard = _create_engagement(is_authorized=True, allowed_ports=[443])
    with pytest.raises(ProhibitedPortError) as exc_info:
        AdapterSecurityEnforcer.validate_adapter_execution(
            engagement=eng,
            target_input="https://target.local/",
            scope_guard=guard,
            ports=[443, 22, 3389],
        )
    assert "Port 22 is not authorized" in str(exc_info.value)


def test_port_budget_limit_enforced() -> None:
    eng, guard = _create_engagement(is_authorized=True, allowed_ports=list(range(1, 200)))
    with pytest.raises(ProhibitedPortError) as exc_info:
        AdapterSecurityEnforcer.validate_adapter_execution(
            engagement=eng,
            target_input="https://target.local/",
            scope_guard=guard,
            ports=list(range(1, 150)),  # 149 ports exceeds 100 limit
        )
    assert "exceeds the maximum external port budget" in str(exc_info.value)


def test_rate_limit_and_timeout_clamping() -> None:
    assert AdapterSecurityEnforcer.clamp_rate_limit(50.0) == 20.0
    assert AdapterSecurityEnforcer.clamp_rate_limit(-5.0) == 1.0
    assert AdapterSecurityEnforcer.clamp_rate_limit(10.0) == 10.0

    assert AdapterSecurityEnforcer.clamp_timeout(600.0) == 300.0
    assert AdapterSecurityEnforcer.clamp_timeout(-10.0) == 60.0
    assert AdapterSecurityEnforcer.clamp_timeout(45.0) == 45.0
