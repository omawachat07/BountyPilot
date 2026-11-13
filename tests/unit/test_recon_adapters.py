"""Unit tests for Pluggable Security Tool CLI Adapters (Phase 2)."""

from unittest.mock import MagicMock, patch

import pytest

from bountypilot.core.exceptions import ToolNotFoundError
from bountypilot.recon.adapters import (
    DnsxAdapter,
    HttpxCliAdapter,
    NaabuAdapter,
    NucleiAdapter,
    SubfinderAdapter,
)


def test_adapters_report_missing_when_not_installed() -> None:
    """Verify adapters detect missing external tools cleanly and never fabricate results."""
    adapters = [
        SubfinderAdapter(),
        DnsxAdapter(),
        HttpxCliAdapter(),
        NaabuAdapter(),
        NucleiAdapter(),
    ]

    for adapter in adapters:
        with patch("shutil.which", return_value=None):
            status = adapter.check_availability()
            assert status.available is False
            assert "not found" in status.reason

            # Calling run() must raise ToolNotFoundError
            with pytest.raises(ToolNotFoundError) as exc_info:
                adapter.run(target="example.com")
            assert "Cannot execute" in str(exc_info.value)


def test_subfinder_adapter_parses_json_output() -> None:
    """Verify subfinder adapter parses JSON stdout when executable is available."""
    adapter = SubfinderAdapter(custom_path="/usr/bin/subfinder")

    mock_proc = MagicMock()
    mock_proc.returncode = 0
    mock_proc.stdout = '{"host": "api.example.com"}\n{"host": "auth.example.com"}\n'
    mock_proc.stderr = ""

    with (
        patch("shutil.which", return_value="/usr/bin/subfinder"),
        patch("subprocess.run", return_value=mock_proc) as mock_run,
    ):
        res = adapter.run("example.com")
        assert res["tool"] == "subfinder"
        assert res["discovered_hosts"] == ["api.example.com", "auth.example.com"]
        assert res["exit_code"] == 0
        mock_run.assert_called_once()


def test_naabu_adapter_parses_open_ports() -> None:
    """Verify naabu adapter parses open port numbers from JSON stdout."""
    adapter = NaabuAdapter(custom_path="/usr/bin/naabu")

    mock_proc = MagicMock()
    mock_proc.returncode = 0
    mock_proc.stdout = '{"host": "127.0.0.1", "port": 3000}\n{"host": "127.0.0.1", "port": 8080}\n'
    mock_proc.stderr = ""

    with (
        patch("shutil.which", return_value="/usr/bin/naabu"),
        patch("subprocess.run", return_value=mock_proc),
    ):
        res = adapter.run("127.0.0.1", ports=[3000, 8080])
        assert res["tool"] == "naabu"
        assert res["open_ports"] == [3000, 8080]
        assert res["exit_code"] == 0
