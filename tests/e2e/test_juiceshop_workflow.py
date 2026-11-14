"""End-to-End verification of the complete Juice Shop assessment and retesting workflow."""

import time

import httpx
import pytest

from bountypilot.core.enums import AssessmentStatus, FindingStatus
from bountypilot.core.models import AuthorizationRecord, TargetDefinition
from bountypilot.crawler.crawler import BoundedCrawler
from bountypilot.engagements.models import Engagement
from bountypilot.findings.correlator import FindingCorrelator
from bountypilot.findings.retest import RetestEngine
from bountypilot.network.client import GuardedHttpClient
from bountypilot.reporting.json_reporter import generate_json_report
from bountypilot.reporting.models import ReportData
from bountypilot.reporting.pdf_reporter import generate_pdf_report
from bountypilot.scope.guard import ScopeGuard
from bountypilot.storage.database import Database
from bountypilot.storage.repository import Repository
from scripts.juice_shop_lab import CONFIG_STATE, start_juice_shop_server


@pytest.fixture(scope="module")
def juice_shop_instance():
    """Ensure Juice Shop server is active with initial clean baseline."""
    server = None
    try:
        httpx.get("http://127.0.0.1:3000/lab/reset-fix")
    except Exception:
        server = start_juice_shop_server()
        time.sleep(0.5)
        httpx.get("http://127.0.0.1:3000/lab/reset-fix")
    yield "http://127.0.0.1:3000"
    if server:
        server.shutdown()


def test_complete_juiceshop_workflow(juice_shop_instance: str, tmp_path: object):
    db_file = str(tmp_path) + "/juiceshop_test.db"
    db = Database(db_file)
    repo = Repository(db)

    # 1. Start Juice Shop (verified alive)
    res = httpx.get(f"{juice_shop_instance}/rest/admin/application-version")
    assert res.status_code == 200
    assert "17.1.1" in res.text

    # 2. Register exact authorized lab target
    target_def = TargetDefinition(
        raw_target=juice_shop_instance,
        normalized_url=f"{juice_shop_instance}/",
        scheme="http",
        hostname="127.0.0.1",
        port=3000,
        allow_subdomains=False,
        allow_private_network=True,
        allowed_ports=[3000],
    )
    eng = Engagement(
        name="OWASP Juice Shop Authorized Lab Assessment",
        description="Controlled security assessment of Juice Shop v17.1.1",
        target_definition=target_def,
        status=AssessmentStatus.PENDING,
    )
    repo.save_engagement(eng)

    # 3. Confirm scope & record authorization assertion
    auth_rec = AuthorizationRecord(
        analyst_name="Auditor Jane Doe",
        target_summary=target_def.normalized_url,
    )
    eng.authorization = auth_rec
    repo.save_engagement(eng)
    assert eng.is_authorized is True

    # 4. Run bounded assessment
    guard = ScopeGuard(
        target_url=target_def.normalized_url,
        allow_subdomains=target_def.allow_subdomains,
        allow_private_network=target_def.allow_private_network,
        allowed_ports=target_def.allowed_ports,
    )

    with GuardedHttpClient(scope_guard=guard) as client:
        crawler = BoundedCrawler(client=client, scope_guard=guard)
        inventory, responses, summary = crawler.crawl(target_def.normalized_url)
        repo.save_endpoints(eng.engagement_id, inventory)

        # 5. Verify discovered routes
        discovered_urls = [ep.url for ep in inventory]
        assert f"{juice_shop_instance}/" in discovered_urls
        assert len(inventory) >= 3

        # Run analyzers
        from bountypilot.analyzers.orchestrator import AnalysisOrchestrator

        orchestrator = AnalysisOrchestrator.create_default(client=client)
        result = orchestrator.run_assessment(
            engagement_id=eng.engagement_id,
            endpoints=inventory,
            responses=responses,
        )
        repo.save_assessment_run(result)

        # 6. Verify findings against actual responses
        findings = FindingCorrelator.correlate(
            engagement_id=eng.engagement_id,
            raw_findings=result.raw_findings,
        )
        repo.save_findings(findings)

        rule_ids = {f.rule_id for f in findings}
        assert "SEC_HDR_NO_CSP" in rule_ids or "HEADER_MISSING_CSP" in rule_ids
        assert (
            "SEC_HDR_NO_CLICKJACKING_DEFENSE" in rule_ids
            or "SEC_HDR_NO_XFO" in rule_ids
            or "HEADER_MISSING_XFO" in rule_ids
        )

        # 7. Inspect sanitized request/response evidence
        csp_finding = next(
            f for f in findings if f.rule_id in ("SEC_HDR_NO_CSP", "HEADER_MISSING_CSP")
        )
        assert len(csp_finding.evidence_items) > 0
        assert "Content-Security-Policy" in csp_finding.evidence_items[0].snippet

        # 8. Apply a safe configuration or application fix
        httpx.get(f"{juice_shop_instance}/lab/apply-fix")
        # Verify that fix is active on server
        fixed_res = httpx.get(f"{juice_shop_instance}/")
        assert "Content-Security-Policy" in fixed_res.headers
        assert "X-Frame-Options" in fixed_res.headers

        # 9. Run targeted retesting
        retest_engine = RetestEngine(repo)

        # Retest CSP finding (now fixed -> must be RESOLVED)
        res_csp = retest_engine.retest_finding(
            csp_finding.finding_id, analyst_note="Enabled CSP header"
        )
        assert res_csp.outcome == "RESOLVED"
        assert res_csp.new_status == FindingStatus.RESOLVED

        # Retest Directory Listing or CORS finding (still unfixed -> must be PERSISTS)
        unfixed_finding = next(
            (
                f
                for f in findings
                if f.rule_id
                in (
                    "DIR_LISTING_ENABLED",
                    "DIRECTORY_LISTING_EXPOSED",
                    "CORS_WILDCARD_WITH_CREDENTIALS",
                )
            ),
            None,
        )
        if unfixed_finding:
            res_unfixed = retest_engine.retest_finding(
                unfixed_finding.finding_id, analyst_note="Checking unfixed weakness"
            )
            assert res_unfixed.outcome == "PERSISTS"
            assert res_unfixed.new_status == FindingStatus.OPEN

        # 10. Confirm resolved and persistent results are distinguished
        updated_findings = repo.get_findings(eng.engagement_id)
        csp_updated = next(f for f in updated_findings if f.finding_id == csp_finding.finding_id)
        assert csp_updated.status == FindingStatus.RESOLVED

        # 11. Export PDF and JSON reports
        report_data = ReportData(
            engagement=eng,
            endpoints=inventory,
            checks=repo.get_latest_checks(eng.engagement_id),
            findings=updated_findings,
        )
        json_report = generate_json_report(report_data)
        assert "OWASP Juice Shop Authorized Lab Assessment" in json_report
        assert "RESOLVED" in json_report or "Resolved" in json_report

        pdf_bytes = generate_pdf_report(report_data)
        assert pdf_bytes.startswith(b"%PDF")
        assert len(pdf_bytes) > 2000

    # 12. Restart environment & verify persistence in new SQLite connection
    del db, repo
    db2 = Database(db_file)
    repo2 = Repository(db2)

    persisted_eng = repo2.get_engagement(eng.engagement_id)
    assert persisted_eng is not None
    assert persisted_eng.name == "OWASP Juice Shop Authorized Lab Assessment"
    assert persisted_eng.is_authorized is True

    persisted_findings = repo2.get_findings(eng.engagement_id)
    assert len(persisted_findings) == len(findings)
    persisted_csp = next(f for f in persisted_findings if f.finding_id == csp_finding.finding_id)
    assert persisted_csp.status == FindingStatus.RESOLVED
