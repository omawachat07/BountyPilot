"""Unit tests for the BountyPilot CLI interface (M7)."""

import contextlib
import os
import tempfile

import pytest

from bountypilot.cli.main import main


@pytest.fixture
def temp_db() -> tuple[str, list[str]]:
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    yield path, ["--db", path]
    with contextlib.suppress(Exception):
        if os.path.exists(path):
            os.remove(path)


def test_cli_version_and_config() -> None:
    """Verify CLI version and config subcommands."""
    assert main(["version"]) == 0
    assert main(["config"]) == 0


def test_cli_engagement_lifecycle(
    temp_db: tuple[str, list[str]], capsys: pytest.CaptureFixture[str]
) -> None:
    """Verify full CLI engagement management workflow."""
    _, db_flags = temp_db

    # 1. Create engagement
    ret_create = main(
        db_flags
        + [
            "engagement",
            "create",
            "--name",
            "Test CLI Engagement",
            "--target",
            "https://app.example.com:8443",
            "--subdomains",
            "--private",
        ]
    )
    assert ret_create == 0
    captured_create = capsys.readouterr()
    assert "Created Engagement: Test CLI Engagement" in captured_create.out

    # 2. List engagements
    ret_list = main(db_flags + ["engagement", "list"])
    assert ret_list == 0
    captured_list = capsys.readouterr()
    assert "Test CLI Engagement" in captured_list.out
    assert "No" in captured_list.out  # Authorized: No

    # Extract Engagement ID from output
    for line in captured_list.out.splitlines():
        if "Test CLI Engagement" in line:
            eng_id = line.split("|")[0].strip()
            break
    else:
        pytest.fail("Failed to extract engagement ID from list output")

    # 3. Authorize engagement
    ret_auth = main(
        db_flags
        + [
            "engagement",
            "authorize",
            "--id",
            eng_id,
            "--analyst",
            "Commander Shepard",
        ]
    )
    assert ret_auth == 0
    captured_auth = capsys.readouterr()
    assert "Authorization recorded for engagement 'Test CLI Engagement'" in captured_auth.out

    # 4. Scope validate
    ret_scope_ok = main(
        [
            "scope",
            "validate",
            "--target",
            "http://127.0.0.1:8000",
            "--private",
            "--url",
            "http://127.0.0.1:8000/dashboard",
        ]
    )
    assert ret_scope_ok == 0

    ret_scope_bad = main(
        [
            "scope",
            "validate",
            "--target",
            "http://127.0.0.1:8000",
            "--private",
            "--url",
            "https://evil.com/hack",
        ]
    )
    assert ret_scope_bad == 1

    # 5. Report generation (empty scan data)
    ret_rep_json = main(db_flags + ["report", "--engagement", eng_id, "--format", "json"])
    assert ret_rep_json == 0
    captured_json = capsys.readouterr()
    assert '"name": "Test CLI Engagement"' in captured_json.out

    ret_rep_md = main(db_flags + ["report", "--engagement", eng_id, "--format", "markdown"])
    assert ret_rep_md == 0
    captured_md = capsys.readouterr()
    assert "# BountyPilot Security Assessment Report: Test CLI Engagement" in captured_md.out

    ret_rep_html = main(db_flags + ["report", "--engagement", eng_id, "--format", "html"])
    assert ret_rep_html == 0
    captured_html = capsys.readouterr()
    assert "<!DOCTYPE html>" in captured_html.out
    assert "Test CLI Engagement" in captured_html.out

    # 6. Delete engagement
    ret_del = main(db_flags + ["engagement", "delete", "--id", eng_id])
    assert ret_del == 0
    captured_del = capsys.readouterr()
    assert "Successfully deleted engagement" in captured_del.out
