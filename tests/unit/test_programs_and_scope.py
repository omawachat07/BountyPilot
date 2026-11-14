"""Unit tests for Program scope management, wildcard matching, CIDR ranges, and authorization lifecycle."""

from __future__ import annotations

import datetime
from collections.abc import Generator

import pytest
from fastapi.testclient import TestClient

from bountypilot.api.app import app
from bountypilot.api.database import get_repository
from bountypilot.core.exceptions import OutOfScopeError, RecordNotFoundError
from bountypilot.core.models import (
    AuthorizationRecord,
    Program,
    TargetDefinition,
    classify_target_environment,
)
from bountypilot.engagements.models import Engagement
from bountypilot.scope.guard import ScopeGuard
from bountypilot.scope.resolver import MockDNSResolver
from bountypilot.storage.database import Database
from bountypilot.storage.repository import Repository


@pytest.fixture
def test_db(tmp_path) -> Database:
    db_file = tmp_path / "test_scope.db"
    return Database(str(db_file))


@pytest.fixture
def repo(test_db: Database) -> Repository:
    return Repository(test_db)


@pytest.fixture
def client(repo: Repository) -> Generator[TestClient, None, None]:
    app.dependency_overrides[get_repository] = lambda: repo
    yield TestClient(app)
    app.dependency_overrides.clear()


@pytest.fixture
def mock_dns() -> MockDNSResolver:
    return MockDNSResolver(
        {
            "example.com": ["93.184.216.34"],
            "api.example.com": ["93.184.216.35"],
            "dev.portal.example.com": ["93.184.216.36"],
            "api.staging.example.net": ["93.184.216.37"],
            "shop.example.com": ["93.184.216.38"],
            "admin.example.com": ["93.184.216.39"],
            "vpn.corp.example.com": ["93.184.216.40"],
            "login.corp.example.com": ["93.184.216.41"],
            "example.net": ["93.184.216.42"],
            "notexample.com": ["93.184.216.43"],
            "attacker.com": ["93.184.216.44"],
        }
    )


def test_classify_target_environment():
    """Verify loopback targets are always classified as local-lab."""
    assert classify_target_environment("http://127.0.0.1:3000", "production") == "local-lab"
    assert classify_target_environment("http://localhost:8080", "production") == "local-lab"
    assert classify_target_environment("http://127.0.0.2:80", "staging") == "local-lab"
    assert classify_target_environment("http://[::1]:8000", "production") == "local-lab"
    assert classify_target_environment("https://api.example.com/v1", "production") == "production"
    assert classify_target_environment("https://staging.example.com", "staging") == "staging"


def test_program_crud(repo: Repository):
    """Verify Program model persistence and CRUD operations."""
    program = Program(
        program_id="prog_alpha_123",
        name="Acme Bug Bounty",
        description="Safe harbor program with standard exclusions.",
        platform="HackerOne",
        policy_url="https://hackerone.com/acme",
    )
    repo.save_program(program)

    retrieved = repo.get_program("prog_alpha_123")
    assert retrieved is not None
    assert retrieved.name == "Acme Bug Bounty"
    assert retrieved.platform == "HackerOne"
    assert retrieved.description == "Safe harbor program with standard exclusions."

    all_progs = repo.list_programs()
    assert len(all_progs) == 1
    assert all_progs[0].program_id == "prog_alpha_123"

    repo.delete_program("prog_alpha_123")
    with pytest.raises(RecordNotFoundError):
        repo.get_program("prog_alpha_123")
    assert len(repo.list_programs()) == 0


def test_scope_guard_wildcard_matching(mock_dns: MockDNSResolver):
    """ScopeGuard must allow subdomains matching wildcard patterns and reject others."""
    guard = ScopeGuard(
        target_url="https://example.com",
        allowed_ports=[443],
        allow_subdomains=False,  # strict on primary hostname, but wildcards allowed
        dns_resolver=mock_dns,
        wildcard_patterns=["*.example.com", "api.*.example.net"],
    )

    # In scope via wildcard
    assert guard.validate_url("https://api.example.com/health").is_allowed is True
    assert guard.validate_url("https://dev.portal.example.com/login").is_allowed is True
    assert guard.validate_url("https://api.staging.example.net/test").is_allowed is True

    # Out of scope
    assert guard.validate_url("https://example.net/test").is_allowed is False
    assert guard.validate_url("https://notexample.com/test").is_allowed is False
    assert guard.validate_url("https://attacker.com/steal").is_allowed is False


def test_scope_guard_exclusions_override_wildcards(mock_dns: MockDNSResolver):
    """Explicit exclusions must take precedence over wildcard patterns."""
    guard = ScopeGuard(
        target_url="https://example.com",
        allowed_ports=[443],
        allow_subdomains=True,
        dns_resolver=mock_dns,
        wildcard_patterns=["*.example.com"],
        excluded_patterns=["admin.example.com", "*.corp.example.com", "https://example.com/logout"],
    )

    # Allowed by wildcard and not excluded
    assert guard.validate_url("https://shop.example.com/products").is_allowed is True
    assert guard.validate_url("https://api.example.com/v1").is_allowed is True

    # Blocked by explicit hostname exclusion
    assert guard.validate_url("https://admin.example.com/").is_allowed is False
    assert guard.validate_url("https://vpn.corp.example.com/").is_allowed is False
    assert guard.validate_url("https://login.corp.example.com/").is_allowed is False

    # Blocked by URL prefix exclusion
    assert guard.validate_url("https://example.com/logout").is_allowed is False


def test_scope_guard_cidr_network_matching():
    """ScopeGuard must allow IPs within authorized CIDR ranges when private network or range is authorized."""
    mock_ip_dns = MockDNSResolver(
        {
            "192.0.2.50": ["192.0.2.50"],
            "198.51.100.200": ["198.51.100.200"],
            "192.0.3.50": ["192.0.3.50"],
            "203.0.113.10": ["203.0.113.10"],
        }
    )
    guard = ScopeGuard(
        target_url="http://192.0.2.1",
        allowed_ports=[80, 8080],
        allow_private_network=True,
        dns_resolver=mock_ip_dns,
        ip_ranges=["192.0.2.0/24", "198.51.100.0/24"],
    )

    assert guard.validate_url("http://192.0.2.50:80/status").is_allowed is True
    assert guard.validate_url("http://198.51.100.200:8080/metrics").is_allowed is True

    # Outside CIDR
    assert guard.validate_url("http://192.0.3.50:80/status").is_allowed is False
    assert guard.validate_url("http://203.0.113.10:80/test").is_allowed is False


def test_authorization_lifecycle_expired(mock_dns: MockDNSResolver):
    """An engagement with an expired testing window must be recognized as unauthorized."""
    past = datetime.datetime.now(datetime.UTC) - datetime.timedelta(hours=2)
    auth = AuthorizationRecord(
        engagement_id="eng_test_exp",
        analyst_name="Auditor Alice",
        target_summary="https://example.com/",
        authorization_basis="Bug Bounty",
        permitted_methods=["passive_recon"],
        expires_at=past,
    )
    eng = Engagement(
        engagement_id="eng_test_exp",
        name="Expired Engagement",
        target_definition=TargetDefinition(
            raw_target="https://example.com",
            normalized_url="https://example.com/",
            scheme="https",
            hostname="example.com",
            port=443,
            allowed_ports=[443],
        ),
        authorization=auth,
    )

    assert eng.is_authorized is False

    # ScopeGuard with expired authorization must reject requests
    guard = ScopeGuard(
        target_url="https://example.com",
        allowed_ports=[443],
        dns_resolver=mock_dns,
        authorization=auth,
    )
    decision = guard.validate_url("https://example.com/")
    assert decision.is_allowed is False
    assert "expired" in decision.reason.lower()

    with pytest.raises(OutOfScopeError, match="expired"):
        guard.assert_in_scope("https://example.com/")


def test_authorization_lifecycle_revoked(mock_dns: MockDNSResolver):
    """A revoked authorization must immediately block execution."""
    auth = AuthorizationRecord(
        engagement_id="eng_test_rev",
        analyst_name="Auditor Alice",
        target_summary="https://example.com/",
        authorization_basis="Bug Bounty",
        permitted_methods=["passive_recon"],
        revoked=True,
        revocation_reason="Target scope paused by program owner",
    )
    eng = Engagement(
        engagement_id="eng_test_rev",
        name="Revoked Engagement",
        target_definition=TargetDefinition(
            raw_target="https://example.com",
            normalized_url="https://example.com/",
            scheme="https",
            hostname="example.com",
            port=443,
            allowed_ports=[443],
        ),
        authorization=auth,
    )

    assert eng.is_authorized is False

    guard = ScopeGuard(
        target_url="https://example.com",
        allowed_ports=[443],
        dns_resolver=mock_dns,
        authorization=auth,
    )
    decision = guard.validate_url("https://example.com/")
    assert decision.is_allowed is False
    assert "revoked" in decision.reason.lower()

    with pytest.raises(OutOfScopeError, match="revoked"):
        guard.assert_in_scope("https://example.com/")


def test_programs_api_lifecycle(client: TestClient):
    """Test REST API for Program creation, scope import, and scope export."""
    # 1. Create Program
    payload = {
        "name": "Global HackerOne Scope",
        "platform": "HackerOne",
        "policy_url": "https://hackerone.com/example",
        "description": "Automated regression testing",
    }
    create_resp = client.post("/api/programs", json=payload)
    assert create_resp.status_code == 201
    prog_data = create_resp.json()
    prog_id = prog_data["program_id"]
    assert prog_data["name"] == "Global HackerOne Scope"

    # 2. List Programs
    list_resp = client.get("/api/programs")
    assert list_resp.status_code == 200
    items = list_resp.json()
    assert any(p["program_id"] == prog_id for p in items)

    # 3. Import Scope into Program
    scope_text = """
    # In-Scope targets
    api.example.com
    *.example.com
    192.0.2.0/24

    # Exclusions
    !billing.example.com
    !admin.example.com
    """
    import_resp = client.post(
        f"/api/programs/{prog_id}/import-scope", json={"scope_text": scope_text}
    )
    assert import_resp.status_code == 200
    import_res = import_resp.json()
    assert import_res["created_targets_count"] >= 1
    assert import_res["exclusions_applied"] >= 2
    assert import_res["wildcard_rules_applied"] >= 1

    # 4. Export Scope
    export_resp = client.get(f"/api/programs/{prog_id}/export-scope")
    assert export_resp.status_code == 200
    export_data = export_resp.json()
    assert "in_scope_domains" in export_data
    assert "exclusions" in export_data
    assert any("billing.example.com" in s for s in export_data["exclusions"])
