"""Extended unit tests for BountyPilot CLI coverage."""

import contextlib
import os
import tempfile
from unittest.mock import MagicMock, patch

import pytest

from bountypilot.cli.main import main
from bountypilot.core.enums import AssessmentStatus, Confidence, FindingStatus, Severity
from bountypilot.core.models import TargetDefinition
from bountypilot.engagements.models import Engagement
from bountypilot.findings.models import Finding
from bountypilot.storage.database import Database
from bountypilot.storage.repository import Repository


@pytest.fixture
def temp_db() -> tuple[str, list[str]]:
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    yield path, ["--db", path]
    with contextlib.suppress(Exception):
        if os.path.exists(path):
            os.remove(path)


def test_cli_empty_list_and_subcommand_help(
    temp_db: tuple[str, list[str]], capsys: pytest.CaptureFixture[str]
) -> None:
    _, db_flags = temp_db

    # Empty list
    assert main(db_flags + ["engagement", "list"]) == 0
    captured = capsys.readouterr()
    assert "No engagements found in database." in captured.out

    # Missing subcommands
    assert main(db_flags + ["engagement"]) == 0
    assert main(db_flags + ["scope"]) == 0
    assert main(db_flags + ["findings"]) == 0


def test_cli_scan_and_recon_unauthorized(
    temp_db: tuple[str, list[str]], capsys: pytest.CaptureFixture[str]
) -> None:
    db_path, db_flags = temp_db

    # Create un-authorized engagement
    assert (
        main(
            db_flags
            + [
                "engagement",
                "create",
                "--name",
                "Unauthorized Test",
                "--target",
                "http://127.0.0.1:8000",
                "--private",
            ]
        )
        == 0
    )
    capsys.readouterr()

    # Get engagement ID
    db = Database(db_path)
    repo = Repository(db)
    engs = repo.list_engagements()
    eng_id = engs[0].engagement_id
    db.close()

    # Attempt scan without authorization
    ret_scan = main(db_flags + ["scan", "--engagement", eng_id])
    assert ret_scan == 1
    captured = capsys.readouterr()
    assert "has not been authorized" in captured.out

    # Attempt recon without authorization
    ret_recon = main(db_flags + ["recon", "--id", eng_id])
    assert ret_recon == 1
    captured_recon = capsys.readouterr()
    assert "is not authorized" in captured_recon.err


def test_cli_findings_management_and_report_file(
    temp_db: tuple[str, list[str]], capsys: pytest.CaptureFixture[str]
) -> None:
    db_path, db_flags = temp_db

    # Create & authorize engagement
    db = Database(db_path)
    repo = Repository(db)
    tdef = TargetDefinition(
        raw_target="http://127.0.0.1:8000",
        normalized_url="http://127.0.0.1:8000",
        scheme="http",
        hostname="127.0.0.1",
        port=8000,
        path="",
        allow_private_network=True,
    )
    eng = Engagement(
        name="Findings Eng",
        description="Testing CLI findings",
        target_definition=tdef,
        status=AssessmentStatus.RUNNING,
    )
    repo.save_engagement(eng)

    # Add a mock finding
    f1 = Finding(
        engagement_id=eng.engagement_id,
        rule_id="RULE-001",
        title="Missing Security Header",
        description="X-Frame-Options is missing",
        category="security_headers",
        severity=Severity.LOW,
        confidence=Confidence.CONFIRMED,
        detection_method="passive",
        reproduction_steps="1. Send GET request to /",
        impact="Low risk UI redressing",
        remediation="Add X-Frame-Options header",
        heuristic_score=3.5,
        status=FindingStatus.OPEN,
    )
    repo.save_findings([f1])
    db.close()

    # List findings
    assert main(db_flags + ["findings", "list", "--engagement", eng.engagement_id]) == 0
    captured = capsys.readouterr()
    assert "Missing Security Header" in captured.out
    assert "Open" in captured.out

    # List with severity filter
    assert (
        main(
            db_flags
            + [
                "findings",
                "list",
                "--engagement",
                eng.engagement_id,
                "--severity",
                "Low",
                "--status",
                "Open",
            ]
        )
        == 0
    )
    captured_filter = capsys.readouterr()
    assert "Missing Security Header" in captured_filter.out

    # Update finding status
    assert (
        main(
            db_flags
            + [
                "findings",
                "update",
                "--id",
                f1.finding_id,
                "--status",
                "Resolved",
                "--notes",
                "Fixed in PR #42",
            ]
        )
        == 0
    )
    captured_upd = capsys.readouterr()
    assert f"Updated finding '{f1.finding_id}' status to 'Resolved'." in captured_upd.out

    # Report with output file
    with tempfile.NamedTemporaryFile(suffix=".md", delete=False) as out_file:
        out_path = out_file.name

    try:
        assert (
            main(
                db_flags
                + [
                    "report",
                    "--engagement",
                    eng.engagement_id,
                    "--format",
                    "markdown",
                    "--output",
                    out_path,
                ]
            )
            == 0
        )
        captured_rep = capsys.readouterr()
        assert f"Report exported successfully to {out_path}" in captured_rep.out
        with open(out_path, encoding="utf-8") as f:
            content = f.read()
            assert "Findings Eng" in content
    finally:
        if os.path.exists(out_path):
            os.remove(out_path)


def test_cli_recon_execution_success(
    temp_db: tuple[str, list[str]], capsys: pytest.CaptureFixture[str]
) -> None:
    db_path, db_flags = temp_db

    # Create & authorize engagement
    assert (
        main(
            db_flags
            + [
                "engagement",
                "create",
                "--name",
                "Recon Eng",
                "--target",
                "http://127.0.0.1:8000",
                "--private",
            ]
        )
        == 0
    )
    db = Database(db_path)
    repo = Repository(db)
    eng = repo.list_engagements()[0]
    db.close()

    assert (
        main(
            db_flags
            + ["engagement", "authorize", "--id", eng.engagement_id, "--analyst", "Alice Lead"]
        )
        == 0
    )
    capsys.readouterr()

    # Mock ReconOrchestrator to avoid long network operations
    mock_summary = MagicMock()
    mock_summary.dns_records = []
    mock_summary.dns_observations = []
    mock_summary.tls_certificates = []
    mock_summary.discovered_assets = []
    mock_summary.port_services = []
    mock_tech = MagicMock()
    mock_tech.category = "framework"
    mock_tech.tech_name = "FastAPI"
    mock_tech.confidence = MagicMock(value="CONFIRMED")
    mock_tech.evidence_source = "HTTP Headers"
    mock_summary.technologies = [mock_tech]

    with patch(
        "bountypilot.recon.orchestrator.ReconOrchestrator.run_recon", return_value=mock_summary
    ):
        ret = main(db_flags + ["recon", "--id", eng.engagement_id, "--ports", "80,443"])
        assert ret == 0

    captured = capsys.readouterr()
    assert "Reconnaissance Complete" in captured.out
    assert "FastAPI" in captured.out


def test_cli_error_handling(
    temp_db: tuple[str, list[str]], capsys: pytest.CaptureFixture[str]
) -> None:
    _, db_flags = temp_db

    # Non-existent engagement in authorize raises RecordNotFoundError (BountyPilotError) -> return 1
    ret = main(
        db_flags + ["engagement", "authorize", "--id", "non-existent-uuid", "--analyst", "Tester"]
    )
    assert ret == 1
    captured = capsys.readouterr()
    assert "BountyPilot Error" in captured.err
