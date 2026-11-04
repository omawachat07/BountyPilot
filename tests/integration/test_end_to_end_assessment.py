"""Live integration smoke test running against local deterministic test server (M9)."""

import contextlib
import os
import tempfile

import pytest

from bountypilot.analyzers.orchestrator import AnalysisOrchestrator
from bountypilot.core.config import CrawlerLimits, NetworkLimits
from bountypilot.core.enums import AssessmentStatus
from bountypilot.core.models import AuthorizationRecord, TargetDefinition
from bountypilot.crawler.crawler import BoundedCrawler
from bountypilot.engagements.models import Engagement
from bountypilot.findings.correlator import FindingCorrelator
from bountypilot.network.client import GuardedHttpClient
from bountypilot.network.rate_limiter import RateLimiter
from bountypilot.reporting.html_reporter import generate_html_report
from bountypilot.reporting.json_reporter import generate_json_report
from bountypilot.reporting.markdown_reporter import generate_markdown_report
from bountypilot.reporting.models import ReportData
from bountypilot.scope.guard import ScopeGuard
from bountypilot.storage.database import Database
from bountypilot.storage.repository import Repository
from tests.fixtures.local_lab_server import LocalLabServer


@pytest.fixture
def local_lab() -> tuple[LocalLabServer, str]:
    server = LocalLabServer()
    server.start()
    yield server, server.base_url
    server.stop()


def test_full_live_assessment_against_local_lab(local_lab: tuple[LocalLabServer, str]) -> None:
    """Execute complete end-to-end assessment against deterministic local server."""
    _, base_url = local_lab

    # 1. Setup isolated database
    fd, db_path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    db = Database(db_path)
    repo = Repository(db)

    try:
        # 2. Define Scope and Engagement
        target_def = TargetDefinition(
            raw_target=base_url,
            normalized_url=f"{base_url}/",
            scheme="http",
            hostname="127.0.0.1",
            port=int(base_url.split(":")[-1]),
            allow_private_network=True,  # Explicit opt-in for local lab!
            allowed_ports=[int(base_url.split(":")[-1])],
        )
        auth = AuthorizationRecord(
            analyst_name="Integration Test Lead",
            target_summary=f"{base_url}/",
        )
        eng = Engagement(
            name="Live Integration Lab Audit",
            description="Testing full pipeline against deterministic lab",
            target_definition=target_def,
            authorization=auth,
            status=AssessmentStatus.PENDING,
        )
        repo.save_engagement(eng)

        # 3. ScopeGuard and Network Engine
        guard = ScopeGuard(
            target_url=target_def.normalized_url,
            allow_private_network=True,
            allowed_ports=target_def.allowed_ports,
        )
        net_limits = NetworkLimits(requests_per_second=5.0)
        crawler_limits = CrawlerLimits(max_depth=2, max_pages=15)

        with GuardedHttpClient(
            scope_guard=guard,
            limits=net_limits,
            rate_limiter=RateLimiter(enabled=False),
        ) as client:
            # 4. Bounded Crawl
            crawler = BoundedCrawler(client=client, scope_guard=guard, limits=crawler_limits)
            inventory, responses, summary = crawler.crawl(target_def.normalized_url)

            assert len(inventory) >= 4
            discovered_urls = [e.url for e in inventory]
            assert any("/profile" in u for u in discovered_urls)
            assert any("/admin" in u for u in discovered_urls)
            assert any("/backups/" in u for u in discovered_urls)

            # Invariant: External offsite link was blocked by ScopeGuard
            assert not any("external-unauthorized.com" in u for u in discovered_urls)
            assert summary.out_of_scope_rejected >= 1

            repo.save_endpoints(eng.engagement_id, inventory)

            # 5. Security Analysis Orchestration
            orchestrator = AnalysisOrchestrator.create_default(client=client)
            assessment_result = orchestrator.run_assessment(
                engagement_id=eng.engagement_id,
                endpoints=inventory,
                responses=responses,
            )
            assert assessment_result.total_checks_executed > 10
            repo.save_assessment_run(assessment_result)

            # 6. Finding Correlation and Scoring
            consolidated_findings = FindingCorrelator.correlate(
                engagement_id=eng.engagement_id,
                raw_findings=assessment_result.raw_findings,
            )
            assert len(consolidated_findings) > 0
            repo.save_findings(consolidated_findings)

            # Check specific weaknesses were flagged accurately
            rule_ids = {f.rule_id for f in consolidated_findings}
            assert "TRANS_CLEARTEXT_HTTP" in rule_ids
            assert "DIR_LISTING_ENABLED" in rule_ids
            assert "HTTP_METHOD_TRACE_ADVERTISED" in rule_ids
            assert "INFO_VERSION_DISCLOSURE" in rule_ids
            assert "COOKIE_MISSING_HTTPONLY" in rule_ids

            # Invariant: Secret token was REDACTED and never appears in any finding or evidence!
            for f in consolidated_findings:
                assert "live_secret_token_12345" not in f.description
                assert "live_secret_token_12345" not in f.impact
                for ev in f.evidence_items:
                    assert "live_secret_token_12345" not in ev.snippet
                    if "COOKIE" in f.rule_id:
                        assert "session_id=[REDACTED]" in ev.snippet

            # 7. Generate Reports
            report_data = ReportData(
                engagement=eng,
                endpoints=inventory,
                checks=assessment_result.checks,
                findings=consolidated_findings,
            )
            json_report = generate_json_report(report_data)
            assert "Live Integration Lab Audit" in json_report
            assert "live_secret_token_12345" not in json_report

            md_report = generate_markdown_report(report_data)
            assert (
                "# BountyPilot Security Assessment Report: Live Integration Lab Audit" in md_report
            )
            assert "live_secret_token_12345" not in md_report

            html_report = generate_html_report(report_data)
            assert "<!DOCTYPE html>" in html_report
            assert "live_secret_token_12345" not in html_report

            eng.status = AssessmentStatus.COMPLETED
            repo.save_engagement(eng)

            # Confirm persistence
            loaded_eng = repo.get_engagement(eng.engagement_id)
            assert loaded_eng.status == AssessmentStatus.COMPLETED
            assert len(repo.get_findings(eng.engagement_id)) == len(consolidated_findings)

    finally:
        db.close()
        if os.path.exists(db_path):
            with contextlib.suppress(OSError):
                os.remove(db_path)
