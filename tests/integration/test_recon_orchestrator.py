"""Live integration test for ReconOrchestrator and persistence lifecycle (Phase 2)."""

import os
import tempfile

import pytest

from bountypilot.core.enums import AssessmentStatus, AuditEventType
from bountypilot.core.exceptions import AuthorizationError
from bountypilot.core.models import AuthorizationRecord, TargetDefinition
from bountypilot.engagements.models import Engagement
from bountypilot.recon.orchestrator import ReconOrchestrator
from bountypilot.scope.guard import ScopeGuard
from bountypilot.storage.database import Database
from bountypilot.storage.repository import Repository
from tests.fixtures.local_lab_server import LocalLabServer


@pytest.fixture
def isolated_repo() -> tuple[Repository, str]:
    """Provide clean isolated SQLite database and repository."""
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    db = Database(path)
    repo = Repository(db)
    yield repo, path
    db.close()
    if os.path.exists(path):
        os.remove(path)


@pytest.fixture
def local_lab() -> tuple[LocalLabServer, str]:
    """Deterministic local lab HTTP server."""
    server = LocalLabServer()
    server.start()
    yield server, server.base_url
    server.stop()


def test_full_recon_orchestrator_integration(
    isolated_repo: tuple[Repository, str],
    local_lab: tuple[LocalLabServer, str],
) -> None:
    """Execute complete reconnaissance lifecycle against live local lab server and verify persistence."""
    repo, _ = isolated_repo
    server, base_url = local_lab

    # 1. Target & Authorized Engagement
    target = TargetDefinition(
        raw_target=base_url,
        normalized_url=f"{base_url}/",
        scheme="http",
        hostname="127.0.0.1",
        port=server.port,
        allow_private_network=True,  # Explicit opt-in for local lab testing!
        allowed_ports=[server.port],
    )
    auth = AuthorizationRecord(
        analyst_name="Recon Lead Analyst",
        target_summary=f"{base_url}/",
    )
    engagement = Engagement(
        name="Local Lab Security Reconnaissance",
        description="Phase 2 integration assessment",
        target_definition=target,
        authorization=auth,
        status=AssessmentStatus.PENDING,
    )
    repo.save_engagement(engagement)

    # 2. ScopeGuard
    guard = ScopeGuard(
        target_url=target.normalized_url,
        allow_private_network=True,
        allowed_ports=[server.port],
    )

    # 3. Instantiate and execute ReconOrchestrator
    orchestrator = ReconOrchestrator(
        engagement=engagement,
        repository=repo,
        scope_guard=guard,
    )

    summary = orchestrator.run_recon(
        additional_subdomains=["api.127.0.0.1", "auth.127.0.0.1"],
        ports_to_scan=[server.port],
    )

    # 4. Verify Summary & Repository Persistence
    assert summary.engagement_id == engagement.engagement_id

    # Verify Port Services persisted and identified
    saved_ports = repo.get_port_services(engagement.engagement_id)
    assert len(saved_ports) >= 1
    lab_port = next(p for p in saved_ports if p.port == server.port)
    assert lab_port.state == "open"
    assert lab_port.service_name in ("http", "unknown")
    assert "Server: Apache" in (lab_port.probe_evidence or "")

    # Verify Technology Fingerprints persisted (Apache detected from Server header)
    saved_tech = repo.get_technology_fingerprints(engagement.engagement_id)
    assert len(saved_tech) >= 1
    assert any("Apache" in t.tech_name for t in saved_tech)

    # Verify Discovered Assets
    saved_assets = repo.get_discovered_assets(engagement.engagement_id)
    assert len(saved_assets) >= 1
    for asset in saved_assets:
        assert asset.verification_status.lower() == "unverified"

    # Verify Audit Events recorded
    audit_events = repo.get_audit_events(engagement.engagement_id)
    event_types = {e.event_type for e in audit_events}
    assert AuditEventType.RECON_STARTED in event_types
    assert AuditEventType.RECON_PORTS_SCANNED in event_types
    assert AuditEventType.RECON_TECH_IDENTIFIED in event_types
    assert AuditEventType.RECON_COMPLETED in event_types


def test_recon_orchestrator_refuses_unauthorized_engagement(
    isolated_repo: tuple[Repository, str],
) -> None:
    """Verify ReconOrchestrator refuses to run without explicit authorization assertion."""
    repo, _ = isolated_repo

    target = TargetDefinition(
        raw_target="http://127.0.0.1:3000",
        normalized_url="http://127.0.0.1:3000/",
        scheme="http",
        hostname="127.0.0.1",
        port=3000,
        allow_private_network=True,
    )
    # Engagement WITHOUT authorization record
    engagement = Engagement(
        name="Unauthorized Recon",
        target_definition=target,
        authorization=None,
    )
    repo.save_engagement(engagement)

    orchestrator = ReconOrchestrator(
        engagement=engagement,
        repository=repo,
    )

    with pytest.raises(AuthorizationError):
        orchestrator.run_recon()
