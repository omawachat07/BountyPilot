"""Comprehensive security audit verification tests for ScopeGuard and private network isolation."""

import httpx
import pytest

from bountypilot.core.exceptions import (
    DNSRebindingError,
    OutOfScopeError,
    ProhibitedMethodError,
    ProhibitedPortError,
    SSRFProtectionError,
)
from bountypilot.network.client import GuardedHttpClient
from bountypilot.scope.guard import ScopeGuard
from bountypilot.scope.resolver import MockDNSResolver


def test_private_network_cannot_access_unauthorized_ports():
    """Verify Juice Shop lab mode cannot access other localhost ports."""
    guard = ScopeGuard(
        target_url="http://127.0.0.1:3000",
        allow_private_network=True,
        allowed_ports=[3000],
    )

    # Authorized port
    dec_3000 = guard.validate_url("http://127.0.0.1:3000/rest/products")
    assert dec_3000.is_allowed is True

    # Unauthorized internal ports must be blocked
    for blocked_port in [22, 80, 8080, 8443, 8501, 8502, 9000]:
        candidate = f"http://127.0.0.1:{blocked_port}/admin"
        decision = guard.validate_url(candidate)
        assert decision.is_allowed is False
        assert f"Port {blocked_port} is not in authorized ports" in decision.reason
        with pytest.raises(ProhibitedPortError):
            guard.assert_in_scope(candidate)


def test_private_network_cannot_access_other_private_hosts():
    """Verify lab mode on localhost cannot pivot to other internal IPs."""
    guard = ScopeGuard(
        target_url="http://localhost:3000",
        allow_private_network=True,
        allowed_ports=[3000],
    )

    other_private_hosts = [
        "192.168.1.1",
        "192.168.0.100",
        "10.0.0.1",
        "10.200.1.5",
        "172.16.0.1",
        "172.17.0.2",  # typical docker bridge IP
        "router.internal",
    ]

    for host in other_private_hosts:
        candidate = f"http://{host}:3000/api"
        decision = guard.validate_url(candidate)
        assert decision.is_allowed is False
        assert "does not match authorized target" in decision.reason
        with pytest.raises(OutOfScopeError):
            guard.assert_in_scope(candidate)


def test_private_network_cannot_access_cloud_metadata():
    """Verify cloud metadata endpoints are unconditionally blocked even with allow_private_network=True."""
    guard = ScopeGuard(
        target_url="http://localhost:3000",
        allow_private_network=True,
        allowed_ports=[3000, 80],
    )

    metadata_targets = [
        "http://169.254.169.254/latest/meta-data/",
        "http://169.254.169.254:3000/api",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://100.100.100.200/latest/meta-data/",
        "http://instance-data/latest/meta-data/",
    ]

    for url in metadata_targets:
        decision = guard.validate_url(url)
        assert decision.is_allowed is False
        assert "cloud metadata" in decision.reason.lower()
        with pytest.raises(SSRFProtectionError):
            guard.assert_in_scope(url)


def test_redirect_validation_blocks_out_of_scope():
    """Verify validate_redirect blocks off-target hops."""
    guard = ScopeGuard(
        target_url="http://localhost:3000",
        allow_private_network=True,
        allowed_ports=[3000],
    )

    current_url = "http://localhost:3000/redirect?to="

    # Safe relative redirect
    dec_rel = guard.validate_redirect(current_url, "/profile")
    assert dec_rel.is_allowed is True

    # Dangerous off-target redirects
    dangerous_redirects = [
        "https://evil.attacker.com/steal",
        "http://localhost:8080/internal-console",
        "http://169.254.169.254/latest/meta-data/",
        "http://192.168.1.1:3000/setup",
        "ftp://localhost:3000/file",
        "javascript:alert(1)",
    ]

    for target in dangerous_redirects:
        decision = guard.validate_redirect(current_url, target)
        assert decision.is_allowed is False


def test_dns_rebinding_interception():
    """Verify DNS rebinding shifting destination IP is intercepted and blocked."""
    mock_dns = MockDNSResolver({"attacker-controlled.local": ["127.0.0.1"]})
    guard = ScopeGuard(
        target_url="http://attacker-controlled.local:3000",
        allow_private_network=True,
        allowed_ports=[3000],
        dns_resolver=mock_dns,
    )

    # First resolution is valid
    decision1 = guard.validate_url("http://attacker-controlled.local:3000/api")
    assert decision1.is_allowed is True
    assert decision1.resolved_ip == "127.0.0.1"

    # Attacker rebinds DNS to a different IP (e.g. 127.0.0.2)
    mock_dns.set_host("attacker-controlled.local", ["127.0.0.2"])

    decision2 = guard.validate_url("http://attacker-controlled.local:3000/api")
    assert decision2.is_allowed is False
    assert "DNS Rebinding detected" in decision2.reason
    with pytest.raises(DNSRebindingError):
        guard.assert_in_scope("http://attacker-controlled.local:3000/api")


def test_guarded_http_client_blocks_destructive_verbs():
    """Verify GuardedHttpClient only permits GET, HEAD, OPTIONS and rejects state-changing verbs."""
    guard = ScopeGuard(
        target_url="http://localhost:3000",
        allow_private_network=True,
        allowed_ports=[3000],
    )
    transport = httpx.MockTransport(lambda _req: httpx.Response(200, text="OK"))

    with GuardedHttpClient(scope_guard=guard, transport=transport) as client:
        # Permitted methods
        r_get = client.get("http://localhost:3000/api")
        assert r_get.status_code == 200

        r_head = client.head("http://localhost:3000/api")
        assert r_head.status_code == 200

        r_options = client.options("http://localhost:3000/api")
        assert r_options.status_code == 200

        # State changing verbs must be rejected
        with pytest.raises(ProhibitedMethodError):
            client.request("POST", "http://localhost:3000/api")

        with pytest.raises(ProhibitedMethodError):
            client.request("PUT", "http://localhost:3000/api")

        with pytest.raises(ProhibitedMethodError):
            client.request("DELETE", "http://localhost:3000/api")

        with pytest.raises(ProhibitedMethodError):
            client.request("PATCH", "http://localhost:3000/api")
