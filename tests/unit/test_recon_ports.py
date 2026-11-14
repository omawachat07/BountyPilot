"""Unit tests for Bounded Port and Service Discovery (Phase 2)."""

import socket
from unittest.mock import MagicMock

import pytest

from bountypilot.core.exceptions import OutOfScopeError, SSRFProtectionError
from bountypilot.core.models import TargetDefinition
from bountypilot.recon.ports import BoundedPortScanner
from bountypilot.scope.guard import ScopeGuard


@pytest.fixture
def lab_port_guard() -> ScopeGuard:
    target = TargetDefinition(
        raw_target="http://127.0.0.1:3000",
        normalized_url="http://127.0.0.1:3000/",
        scheme="http",
        hostname="127.0.0.1",
        port=3000,
        allow_private_network=True,
        allowed_ports=[3000, 8080],
    )
    return ScopeGuard(
        target_url=target.normalized_url,
        allow_private_network=True,
        allowed_ports=[3000, 8080],
    )


def test_port_scanner_rejects_unauthorized_ports(lab_port_guard: ScopeGuard) -> None:
    """Verify scanner strictly rejects ports outside the target's authorized port list."""
    scanner = BoundedPortScanner()

    # Port 22 is NOT in allowed_ports [3000, 8080]
    res = scanner.scan_single_port(
        hostname="127.0.0.1",
        port=22,
        engagement_id="eng_test",
        scope_guard=lab_port_guard,
    )

    assert res.state == "scope_rejected"
    assert res.service_name == "unauthorized"
    assert "Refused by ScopeGuard" in (res.probe_evidence or "")


def test_port_scanner_rejects_out_of_scope_host(lab_port_guard: ScopeGuard) -> None:
    """Verify scanner refuses to scan unauthorized hostnames."""
    scanner = BoundedPortScanner()

    with pytest.raises(OutOfScopeError):
        scanner.scan_single_port(
            hostname="unauthorized-external.com",
            port=3000,
            engagement_id="eng_test",
            scope_guard=lab_port_guard,
        )


def test_port_scanner_enforces_ssrf_boundary() -> None:
    """Verify scanner rejects cloud metadata or private IP without explicit opt-in."""
    target = TargetDefinition(
        raw_target="http://example.com",
        normalized_url="http://example.com/",
        scheme="http",
        hostname="example.com",
        port=80,
        allow_private_network=False,  # Private network disallowed!
        allowed_ports=[80],
    )
    guard = ScopeGuard(
        target_url=target.normalized_url, allow_private_network=False, allowed_ports=[80]
    )
    scanner = BoundedPortScanner()

    # Mock DNS resolving to AWS metadata IP
    mock_resolver = MagicMock()
    mock_resolver.resolve.return_value = ["169.254.169.254"]
    guard.resolver = mock_resolver

    with pytest.raises(SSRFProtectionError):
        scanner.scan_single_port(
            hostname="example.com",
            port=80,
            engagement_id="eng_test",
            scope_guard=guard,
        )


def test_port_scanner_detects_open_port() -> None:
    """Verify scanner identifies an open TCP port on loopback."""
    # Spin up a temporary loopback socket
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.bind(("127.0.0.1", 0))
    server_sock.listen(1)
    port = server_sock.getsockname()[1]

    target = TargetDefinition(
        raw_target=f"http://127.0.0.1:{port}",
        normalized_url=f"http://127.0.0.1:{port}/",
        scheme="http",
        hostname="127.0.0.1",
        port=port,
        allow_private_network=True,
        allowed_ports=[port],
    )
    guard = ScopeGuard(
        target_url=target.normalized_url, allow_private_network=True, allowed_ports=[port]
    )
    scanner = BoundedPortScanner(timeout=1.0)

    try:
        res = scanner.scan_single_port("127.0.0.1", port, "eng_test", guard)
        assert res.state == "open"
        assert res.port == port
    finally:
        server_sock.close()
