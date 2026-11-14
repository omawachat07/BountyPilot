"""Comprehensive unit and security tests for Milestone M1 (Scope & Engagements)."""

import pytest

from bountypilot.core.enums import AssessmentStatus, AuditEventType
from bountypilot.core.exceptions import (
    AuthorizationError,
    DNSRebindingError,
    InvalidTargetError,
    ProhibitedPortError,
    ProhibitedSchemeError,
    RecordNotFoundError,
    SSRFProtectionError,
)
from bountypilot.engagements.manager import EngagementManager
from bountypilot.scope.guard import ScopeGuard
from bountypilot.scope.ip_guard import evaluate_ip_address, is_cloud_metadata_hostname
from bountypilot.scope.normalizer import normalize_target_url
from bountypilot.scope.resolver import MockDNSResolver


def test_url_normalization_standard() -> None:
    """Verify normal URL normalization, default ports, and fragment stripping."""
    norm = normalize_target_url("HTTPS://EXAMPLE.COM:443/test/path#fragment")
    assert norm.scheme == "https"
    assert norm.hostname == "example.com"
    assert norm.port == 443
    assert norm.path == "/test/path"
    assert norm.origin == "https://example.com"
    assert norm.url == "https://example.com/test/path"


def test_url_normalization_edge_cases() -> None:
    """Verify query string preservation, redundant slashes, and IDNA encoding."""
    # Redundant slashes in path
    norm1 = normalize_target_url("http://example.org///api///v1")
    assert norm1.path == "/api/v1"

    # Query string preserved
    norm2 = normalize_target_url("https://example.org/search?q=test&page=1")
    assert norm2.query == "q=test&page=1"
    assert norm2.url == "https://example.org/search?q=test&page=1"

    # Internationalized Domain Name (IDNA)
    norm3 = normalize_target_url("https://bücher.example/de")
    assert norm3.hostname == "xn--bcher-kva.example"


def test_prohibited_schemes_rejected() -> None:
    """Verify that unsupported URL schemes are rejected."""
    prohibited = [
        "ftp://example.com",
        "file:///etc/passwd",
        "gopher://example.com",
        "javascript:alert(1)",
        "data:text/html,<h1>test</h1>",
    ]
    for url in prohibited:
        with pytest.raises(ProhibitedSchemeError):
            normalize_target_url(url)


def test_userinfo_in_url_rejected() -> None:
    """Verify that embedded credentials/userinfo are strictly rejected."""
    credentials_urls = [
        "http://admin:secret@example.com/",
        "https://analyst@example.com/app",
        "http://user:password@127.0.0.1:8080",
    ]
    for url in credentials_urls:
        with pytest.raises(InvalidTargetError, match="embedded userinfo"):
            normalize_target_url(url)


def test_ssrf_ip_evaluation_defaults() -> None:
    """Verify default blocking of loopback, private, link-local, and cloud metadata."""
    # Cloud metadata
    ok, reason = evaluate_ip_address("169.254.169.254", allow_private_network=False)
    assert not ok
    assert "cloud metadata" in reason

    # Link-local IPv4 & IPv6
    ok, reason = evaluate_ip_address("169.254.1.1", allow_private_network=False)
    assert not ok
    assert "link-local" in reason

    ok, reason = evaluate_ip_address("fe80::1", allow_private_network=False)
    assert not ok
    assert "link-local" in reason

    # Loopback (blocked by default)
    ok, reason = evaluate_ip_address("127.0.0.1", allow_private_network=False)
    assert not ok
    assert "loopback" in reason

    # Private RFC1918 (blocked by default)
    for priv_ip in ["10.0.0.1", "172.16.5.10", "192.168.1.100"]:
        ok, reason = evaluate_ip_address(priv_ip, allow_private_network=False)
        assert not ok
        assert "private" in reason

    # Public IP (allowed)
    ok, reason = evaluate_ip_address("93.184.216.34", allow_private_network=False)
    assert ok
    assert "Public IP" in reason


def test_ssrf_private_network_opt_in() -> None:
    """Verify loopback and private networks are allowed ONLY when opt-in is enabled."""
    # Loopback allowed with opt-in
    ok_loop, _ = evaluate_ip_address("127.0.0.1", allow_private_network=True)
    assert ok_loop

    # Private RFC1918 allowed with opt-in
    ok_priv, _ = evaluate_ip_address("192.168.1.50", allow_private_network=True)
    assert ok_priv

    # Cloud metadata is NEVER allowed, even with private network opt-in!
    ok_meta, reason_meta = evaluate_ip_address("169.254.169.254", allow_private_network=True)
    assert not ok_meta
    assert "cloud metadata" in reason_meta

    # Link-local is NEVER allowed, even with private network opt-in!
    ok_ll, _ = evaluate_ip_address("169.254.10.20", allow_private_network=True)
    assert not ok_ll


def test_cloud_metadata_hostnames() -> None:
    """Verify metadata hostname detection."""
    assert is_cloud_metadata_hostname("metadata.google.internal")
    assert is_cloud_metadata_hostname("compute.metadata.google.internal")
    assert is_cloud_metadata_hostname("metadata.internal")
    assert not is_cloud_metadata_hostname("example.com")


def test_scope_guard_in_scope_and_out_of_scope() -> None:
    """Verify ScopeGuard exact match and rejection of external domains."""
    mock_dns = MockDNSResolver({"app.example.com": ["93.184.216.34"]})
    guard = ScopeGuard(
        target_url="https://app.example.com/login",
        allow_subdomains=False,
        dns_resolver=mock_dns,
    )

    # In-scope URL
    decision = guard.validate_url("https://app.example.com/dashboard")
    assert decision.is_allowed
    assert decision.resolved_ip == "93.184.216.34"

    # Out-of-scope domain
    decision_ext = guard.validate_url("https://evil.com/hack")
    assert not decision_ext.is_allowed
    assert "does not match authorized target" in decision_ext.reason


def test_scope_guard_subdomain_handling() -> None:
    """Verify subdomain scoping when enabled vs disabled."""
    mock_dns = MockDNSResolver(
        {
            "example.com": ["93.184.216.34"],
            "api.example.com": ["93.184.216.35"],
            "attacker-example.com": ["93.184.216.36"],
        }
    )

    # Disabled subdomains
    guard_no_sub = ScopeGuard(
        target_url="https://example.com",
        allow_subdomains=False,
        dns_resolver=mock_dns,
    )
    dec1 = guard_no_sub.validate_url("https://api.example.com")
    assert not dec1.is_allowed
    assert "subdomains disabled" in dec1.reason

    # Enabled subdomains
    guard_with_sub = ScopeGuard(
        target_url="https://example.com",
        allow_subdomains=True,
        dns_resolver=mock_dns,
    )
    dec2 = guard_with_sub.validate_url("https://api.example.com")
    assert dec2.is_allowed

    # Suffix similarity attack (e.g. attacker-example.com is NOT a subdomain of example.com)
    dec3 = guard_with_sub.validate_url("https://attacker-example.com")
    assert not dec3.is_allowed


def test_scope_guard_port_enforcement() -> None:
    """Verify unauthorized ports are rejected."""
    mock_dns = MockDNSResolver({"example.com": ["93.184.216.34"]})
    guard = ScopeGuard(
        target_url="https://example.com",
        allowed_ports=[443, 8443],
        dns_resolver=mock_dns,
    )

    # Allowed alternate port
    dec1 = guard.validate_url("https://example.com:8443/app")
    assert dec1.is_allowed

    # Prohibited port
    dec2 = guard.validate_url("https://example.com:22/ssh")
    assert not dec2.is_allowed
    assert "not in authorized ports" in dec2.reason

    with pytest.raises(ProhibitedPortError):
        guard.assert_in_scope("https://example.com:22/ssh")


def test_scope_guard_dns_rebinding_defense() -> None:
    """Verify ScopeGuard detects and rejects DNS rebinding."""
    mock_dns = MockDNSResolver()
    # Initially resolves to public IP
    mock_dns.set_host("rebind.example.com", ["93.184.216.34"])

    guard = ScopeGuard(
        target_url="https://rebind.example.com",
        dns_resolver=mock_dns,
    )

    # First request: ok and pins IP 93.184.216.34
    dec1 = guard.validate_url("https://rebind.example.com/first")
    assert dec1.is_allowed
    assert dec1.resolved_ip == "93.184.216.34"

    # Simulate DNS Rebinding: Attacker switches DNS to a different IP
    mock_dns.set_host("rebind.example.com", ["93.184.216.35"])

    dec2 = guard.validate_url("https://rebind.example.com/second")
    assert not dec2.is_allowed
    assert "DNS Rebinding detected" in dec2.reason

    with pytest.raises(DNSRebindingError):
        guard.assert_in_scope("https://rebind.example.com/second")


def test_scope_guard_dns_rebinding_to_metadata() -> None:
    """Verify rebinding directly to cloud metadata is intercepted by SSRF protection."""
    mock_dns = MockDNSResolver()
    mock_dns.set_host("rebind.example.com", ["93.184.216.34"])
    guard = ScopeGuard(target_url="https://rebind.example.com", dns_resolver=mock_dns)
    assert guard.validate_url("https://rebind.example.com").is_allowed

    # Rebind to metadata
    mock_dns.set_host("rebind.example.com", ["169.254.169.254"])
    with pytest.raises(SSRFProtectionError):
        guard.assert_in_scope("https://rebind.example.com/step2")


def test_scope_guard_redirect_validation() -> None:
    """Verify safe in-scope relative redirect and rejection of off-site redirects."""
    mock_dns = MockDNSResolver(
        {
            "example.com": ["93.184.216.34"],
            "attacker.com": ["93.184.216.35"],
        }
    )
    guard = ScopeGuard(
        target_url="https://example.com/home",
        dns_resolver=mock_dns,
    )

    # In-scope relative redirect
    dec_rel = guard.validate_redirect("https://example.com/home", "/profile")
    assert dec_rel.is_allowed
    assert dec_rel.normalized_url is not None
    assert dec_rel.normalized_url.url == "https://example.com/profile"

    # Out-of-scope absolute redirect
    dec_ext = guard.validate_redirect("https://example.com/home", "https://attacker.com/evil")
    assert not dec_ext.is_allowed
    assert "does not match authorized target" in dec_ext.reason

    # Redirect to cloud metadata
    dec_meta = guard.validate_redirect("https://example.com/home", "http://169.254.169.254/latest")
    assert not dec_meta.is_allowed


def test_engagement_lifecycle_and_authorization() -> None:
    """Verify engagement creation, authorization assertion, and ScopeGuard enforcement."""
    manager = EngagementManager()
    eng = manager.create_engagement(
        name="Test Audit",
        raw_target="https://target.local:8080/app",
        allow_private_network=True,
    )

    assert eng.name == "Test Audit"
    assert eng.target_definition.port == 8080
    assert eng.status == AssessmentStatus.PENDING
    assert not eng.is_authorized

    # Attempting to create ScopeGuard before authorization must fail
    mock_dns = MockDNSResolver({"target.local": ["127.0.0.1"]})
    with pytest.raises(AuthorizationError, match="lacks explicit authorization"):
        manager.create_scope_guard(eng.engagement_id, dns_resolver=mock_dns)

    # Record authorization assertion
    auth_rec = manager.record_authorization(
        engagement_id=eng.engagement_id,
        analyst_name="Security Analyst Alice",
    )
    assert auth_rec.analyst_name == "Security Analyst Alice"
    assert eng.is_authorized

    # ScopeGuard can now be safely initialized
    guard = manager.create_scope_guard(eng.engagement_id, dns_resolver=mock_dns)
    assert guard is not None

    # Audit history check
    history = manager.get_audit_history(eng.engagement_id)
    event_types = [h.event_type for h in history]
    assert AuditEventType.ENGAGEMENT_CREATED in event_types
    assert AuditEventType.AUTHORIZATION_RECORDED in event_types

    # Deletion test
    assert manager.delete_engagement(eng.engagement_id) is True
    with pytest.raises(RecordNotFoundError):
        manager.get_engagement(eng.engagement_id)


def test_url_normalization_validation_failures() -> None:
    """Verify robust rejection of invalid URLs and edge-case inputs."""
    with pytest.raises(InvalidTargetError, match="cannot be empty"):
        normalize_target_url("")

    with pytest.raises(InvalidTargetError, match="cannot be empty"):
        normalize_target_url("   ")

    with pytest.raises(InvalidTargetError, match="Invalid port number"):
        normalize_target_url("http://example.com:0")

    with pytest.raises(InvalidTargetError, match="Invalid port number"):
        normalize_target_url("http://example.com:65536")

    with pytest.raises(InvalidTargetError, match="Target URL must include a valid hostname"):
        normalize_target_url("http://")

    with pytest.raises(InvalidTargetError):
        normalize_target_url("http://" + "x" * 1000 + ".com")


def test_adapter_security_enforcer_clamping_and_audit() -> None:
    """Verify safety clamping and audit creation in AdapterSecurityEnforcer."""
    from bountypilot.recon.adapters.security import (
        MAX_EXTERNAL_RATE_LIMIT,
        MAX_EXTERNAL_TIMEOUT_SECONDS,
        AdapterSecurityEnforcer,
    )

    assert AdapterSecurityEnforcer.clamp_rate_limit(0) == 1.0
    assert AdapterSecurityEnforcer.clamp_rate_limit(-5.0) == 1.0
    assert AdapterSecurityEnforcer.clamp_rate_limit(500.0) == MAX_EXTERNAL_RATE_LIMIT
    assert AdapterSecurityEnforcer.clamp_rate_limit(2.5) == 2.5

    assert AdapterSecurityEnforcer.clamp_timeout(0) == 60.0
    assert AdapterSecurityEnforcer.clamp_timeout(-1.0) == 60.0
    assert AdapterSecurityEnforcer.clamp_timeout(9999.0) == MAX_EXTERNAL_TIMEOUT_SECONDS
    assert AdapterSecurityEnforcer.clamp_timeout(30.0) == 30.0

    evt = AdapterSecurityEnforcer.create_audit_record(
        engagement_id="eng-123",
        tool_name="katana",
        target="http://127.0.0.1:8000",
        parameters={"depth": 3},
    )
    assert evt.engagement_id == "eng-123"
    assert evt.event_type == AuditEventType.RECON_STARTED
    assert "katana" in evt.description
