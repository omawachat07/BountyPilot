"""Automated end-to-end UI workflow tests using streamlit.testing.v1.AppTest (M8)."""

import contextlib
import os
import tempfile
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from bountypilot.core.enums import AssessmentStatus, Confidence, FindingStatus, Severity
from bountypilot.core.models import AuthorizationRecord, TargetDefinition
from bountypilot.crawler.models import EndpointRecord
from bountypilot.engagements.models import Engagement
from bountypilot.findings.models import EvidenceItem, Finding
from bountypilot.storage.database import Database
from bountypilot.storage.repository import Repository

APP_PATH = str(
    Path(__file__).resolve().parent.parent.parent / "src" / "bountypilot" / "ui" / "app.py"
)


@pytest.fixture
def isolated_db() -> tuple[str, Repository]:
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    db = Database(path)
    repo = Repository(db)
    os.environ["BOUNTYPILOT_DB"] = path
    yield path, repo
    db.close()
    if os.path.exists(path):
        with contextlib.suppress(OSError):
            os.remove(path)
    if "BOUNTYPILOT_DB" in os.environ:
        del os.environ["BOUNTYPILOT_DB"]


def test_ui_empty_state_and_navigation(isolated_db: tuple[str, Repository]) -> None:
    """Step 1: Start with empty database and test page navigation."""
    _, repo = isolated_db
    assert len(repo.list_engagements()) == 0

    at = AppTest.from_file(APP_PATH, default_timeout=10)
    at.run()
    assert not at.exception
    assert "Assessment Operations Dashboard" in at.title[0].value
    assert "No engagements registered yet" in at.info[0].value

    # Navigate to Engagements
    at.radio(key="nav_radio").set_value("Engagements").run()
    assert not at.exception
    assert "Engagement Scope & Authorization" in at.title[0].value


def test_ui_complete_assessment_workflow(isolated_db: tuple[str, Repository]) -> None:
    """
    Test complete 10-step lifecycle workflow:
    1. Empty database
    2. Create engagement
    3. Define scope & 4. Record authorization acknowledgement
    5. Run assessment (pre-populated deterministic data)
    6. View endpoint inventory
    7. Inspect findings
    8. Update finding status
    9. Export reports (JSON, Markdown, HTML)
    10. Reopen application and verify persisted history.
    """
    _, repo = isolated_db

    # Steps 2, 3, 4: Create authorized engagement in database
    target = TargetDefinition(
        raw_target="http://127.0.0.1:8000",
        normalized_url="http://127.0.0.1:8000/",
        scheme="http",
        hostname="127.0.0.1",
        port=8000,
        allow_private_network=True,
    )
    auth = AuthorizationRecord(
        analyst_name="Agent Lead",
        target_summary="http://127.0.0.1:8000/",
    )
    eng = Engagement(
        name="Local Deterministic Lab",
        description="Offline mock assessment",
        target_definition=target,
        authorization=auth,
        status=AssessmentStatus.COMPLETED,
    )
    repo.save_engagement(eng)

    # Step 5: Save endpoints and correlated findings
    ep = EndpointRecord(
        url="http://127.0.0.1:8000/login",
        method="GET",
        status_code=200,
        content_type="text/html",
        byte_size=850,
        response_time_ms=15.0,
    )
    repo.save_endpoints(eng.engagement_id, [ep])

    ev = EvidenceItem(
        url=ep.url,
        snippet="Set-Cookie: sessionid=[REDACTED]; HttpOnly missing",
    )
    finding = Finding(
        finding_id="BP-UI-001",
        engagement_id=eng.engagement_id,
        rule_id="COOKIE_MISSING_HTTPONLY",
        title="Session Cookie Missing HttpOnly",
        description="Session token accessible via JavaScript",
        category="Session Management",
        severity=Severity.LOW,
        confidence=Confidence.CONFIRMED,
        affected_urls=[ep.url],
        evidence_items=[ev],
        detection_method="Passive inspection",
        reproduction_steps="GET /login",
        impact="XSS token exfiltration",
        remediation="Add HttpOnly attribute",
        cwe_id="CWE-1004",
        heuristic_score=2.5,
        status=FindingStatus.OPEN,
    )
    repo.save_findings([finding])

    # Run AppTest
    at = AppTest.from_file(APP_PATH, default_timeout=10)
    at.run()
    assert not at.exception

    # Step 6: Test Endpoint Inventory page
    at.radio(key="nav_radio").set_value("Endpoint Inventory").run()
    assert not at.exception
    assert "Discovered Endpoint Inventory" in at.title[0].value
    assert len(at.dataframe) > 0

    # Step 7: Test Findings view
    at.radio(key="nav_radio").set_value("Findings").run()
    assert not at.exception
    assert "Assessment Findings" in at.title[0].value
    assert "Session Cookie Missing HttpOnly" in at.expander[0].label

    # Step 8: Update finding status to Accepted Risk
    repo.update_finding_status("BP-UI-001", FindingStatus.ACCEPTED_RISK, notes="Accepted for lab")
    updated_f = repo.get_findings(eng.engagement_id)[0]
    assert updated_f.status == FindingStatus.ACCEPTED_RISK
    assert updated_f.status_notes == "Accepted for lab"

    # Step 9: Test Reports page
    at.radio(key="nav_radio").set_value("Reports").run()
    assert not at.exception
    assert "Assessment Reports" in at.title[0].value
    assert len(at.download_button) > 0

    # Switch report formats
    at.radio(key="rep_fmt_radio").set_value("JSON").run()
    assert not at.exception
    assert len(at.download_button) > 0

    at.radio(key="rep_fmt_radio").set_value("Sanitized HTML").run()
    assert not at.exception
    assert len(at.download_button) > 0

    # Step 10: Reopen application and confirm persisted history
    at_reopen = AppTest.from_file(APP_PATH, default_timeout=10)
    at_reopen.run()
    assert not at_reopen.exception
    # Check that Overview reflects 1 engagement and 1 finding
    assert at_reopen.metric[0].value == "1"  # Total Engagements
    assert at_reopen.metric[1].value == "1"  # Active Findings
