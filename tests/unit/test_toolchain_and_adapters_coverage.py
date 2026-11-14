"""Unit tests expanding coverage for ToolchainManager, KatanaAdapter, and NmapAdapter."""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from bountypilot.recon.adapters.katana import KatanaAdapter
from bountypilot.recon.adapters.nmap import NmapAdapter
from bountypilot.recon.base import AdapterStatus, ExecutionStatus
from bountypilot.scope.guard import ScopeGuard
from bountypilot.tools.manager import (
    PINNED_TOOLS,
    ToolchainManager,
)


@pytest.fixture
def temp_manager(tmp_path: Path) -> ToolchainManager:
    return ToolchainManager(tools_dir=tmp_path / "managed_tools")


# ==============================================================================
# TOOLCHAIN MANAGER COVERAGE TESTS
# ==============================================================================


def test_manager_paths_and_manifest(temp_manager: Path) -> None:
    mgr = temp_manager
    assert mgr.ensure_tools_dir().is_dir()

    # Manifest read when empty / non-existent
    assert mgr._read_manifest() == {}

    # Write and read manifest
    sample_data = {"subfinder": {"version": "v2.17.0", "status": "active"}}
    mgr._write_manifest(sample_data)
    assert mgr._read_manifest() == sample_data

    # Corrupt manifest file handling
    mgr.manifest_file.write_text("invalid json {")
    assert mgr._read_manifest() == {}


def test_get_tool_executable_path(temp_manager: ToolchainManager) -> None:
    mgr = temp_manager

    # 1. Unknown tool
    assert mgr.get_tool_executable_path("unknown_nonexistent") is None

    # 2. Tool in tools_dir / name / binary_name
    subfinder_dir = mgr.tools_dir / "subfinder"
    subfinder_dir.mkdir(parents=True, exist_ok=True)
    bin_path = subfinder_dir / PINNED_TOOLS["subfinder"].binary_name
    bin_path.write_bytes(b"dummy binary")

    found = mgr.get_tool_executable_path("subfinder")
    assert found == str(bin_path)

    # 3. Tool in tools_dir / binary_name
    dnsx_bin = mgr.tools_dir / PINNED_TOOLS["dnsx"].binary_name
    dnsx_bin.write_bytes(b"dummy dnsx")
    assert mgr.get_tool_executable_path("dnsx") == str(dnsx_bin)


def test_get_tool_status_unknown_and_installed(temp_manager: ToolchainManager) -> None:
    mgr = temp_manager

    # Unknown tool raises ValueError
    with pytest.raises(ValueError, match="Unknown tool"):
        mgr.get_tool_status("nonexistent_tool")

    # Installed tool
    subfinder_dir = mgr.tools_dir / "subfinder"
    subfinder_dir.mkdir(parents=True, exist_ok=True)
    bin_path = subfinder_dir / PINNED_TOOLS["subfinder"].binary_name
    bin_path.write_bytes(b"mock binary")

    mgr._write_manifest(
        {
            "subfinder": {
                "installed_version": "v2.17.0",
                "last_verification": "2026-11-14T00:00:00Z",
            }
        }
    )

    mock_adapter = MagicMock()
    mock_adapter.check_availability.return_value = MagicMock(available=True, version="v2.17.0")
    with patch("bountypilot.tools.manager.ToolRegistry.get_adapter", return_value=mock_adapter):
        status = mgr.get_tool_status("subfinder")
        assert status["name"] == "subfinder"
        assert status["is_installed"] is True
        assert status["installed_version"] is not None and "2.17.0" in status["installed_version"]
        assert status["health_status"] == "active"


def test_install_tool_mocked_success(temp_manager: ToolchainManager) -> None:
    mgr = temp_manager

    # Unknown tool
    with pytest.raises(ValueError, match="Unknown tool"):
        mgr.install_tool("fake_tool", confirm=True)

    # Confirm False
    with pytest.raises(PermissionError):
        mgr.install_tool("subfinder", confirm=False)

    # Mock successful download and extraction
    tool_def = PINNED_TOOLS["subfinder"]

    # Create dummy zip with binary inside
    zip_buffer = io.BytesIO()
    with zipfile.ZipFile(zip_buffer, "w") as zf:
        zf.writestr(tool_def.binary_name, b"mock subfinder binary content")
    zip_bytes = zip_buffer.getvalue()

    import hashlib

    zip_sha = hashlib.sha256(zip_bytes).hexdigest()

    # Mock tool_def checksum to match our test zip
    with (
        patch.object(tool_def, "sha256_checksum", zip_sha),
        patch("subprocess.run") as mock_subproc,
        patch("bountypilot.recon.adapters.ToolRegistry.get_adapter") as mock_get_adapter,
    ):
        mock_a = MagicMock()
        mock_avail = MagicMock()
        mock_avail.version = "v2.17.0"
        mock_a.check_availability.return_value = mock_avail
        mock_get_adapter.return_value = mock_a

        # Subprocess writes our zip archive
        def fake_download(*args, **_kwargs):
            archive_path = Path(args[0][args[0].index("-o") + 1])
            archive_path.write_bytes(zip_bytes)
            return MagicMock(returncode=0)

        mock_subproc.side_effect = fake_download
        res = mgr.install_tool("subfinder", confirm=True)
        assert res["installed"] is True
        assert res["name"] == "subfinder"
        assert Path(res["path"]).is_file()


def test_install_nuclei_templates_mocked(temp_manager: ToolchainManager) -> None:
    mgr = temp_manager

    with pytest.raises(PermissionError):
        mgr.install_nuclei_templates(confirm=False)

    # Create test zip archive
    zip_buffer = io.BytesIO()
    with zipfile.ZipFile(zip_buffer, "w") as zf:
        zf.writestr("nuclei-templates-10.5.2/http/cves/cve.yaml", "id: cve-test")
    zip_bytes = zip_buffer.getvalue()

    with (
        patch("subprocess.run") as mock_subproc,
        patch("hashlib.sha256") as mock_hasher,
    ):
        mock_h = MagicMock()
        mock_h.hexdigest.return_value = (
            "24551e1ef6a5f99f6a0a3cb98abc4325a1e554367d2a8ce09caaf82d860cd50b"
        )
        mock_hasher.return_value = mock_h

        def fake_download(*args, **_kwargs):
            archive_path = Path(args[0][args[0].index("-o") + 1])
            archive_path.write_bytes(zip_bytes)
            return MagicMock(returncode=0)

        mock_subproc.side_effect = fake_download
        res = mgr.install_nuclei_templates(confirm=True)
        assert res["installed"] is True
        assert "nuclei-templates" in res["path"]


# ==============================================================================
# KATANA & NMAP ADAPTERS COVERAGE TESTS
# ==============================================================================


def test_katana_adapter_execution() -> None:
    adapter = KatanaAdapter()

    # 1. ScopeGuard out-of-scope rejection
    guard = ScopeGuard(
        target_url="http://127.0.0.1:8080/", allow_private_network=True, allowed_ports=[8080]
    )
    with patch.object(
        adapter,
        "check_availability",
        return_value=AdapterStatus(
            "katana",
            "ProjectDiscovery Katana",
            available=True,
            version="v1.8.0",
            path="/fake/katana",
        ),
    ):
        res_blocked = adapter.run(
            target="https://unauthorized.evil.com/path",
            scope_guard=guard,
        )
        assert res_blocked.status == ExecutionStatus.FAILED
        assert "rejected by ScopeGuard" in (res_blocked.error_message or "")

    # 2. Execution with mock stdout lines
    mock_json_line = json.dumps(
        {
            "request": {"endpoint": "http://127.0.0.1:8080/api/v1/users", "method": "GET"},
            "response": {"status_code": 200},
        }
    )
    invalid_line = "{invalid json"

    with (
        patch.object(
            adapter,
            "check_availability",
            return_value=AdapterStatus(
                "katana",
                "ProjectDiscovery Katana",
                available=True,
                version="v1.8.0",
                path="/fake/katana",
            ),
        ),
        patch.object(adapter, "execute_subprocess") as mock_exec,
    ):

        def fake_subprocess(*_args, **kwargs):
            cb = kwargs.get("line_callback")
            if cb:
                cb(mock_json_line)
                cb(invalid_line)
                cb("Non-json line")
            from bountypilot.recon.base import ToolExecutionResult

            return ToolExecutionResult(
                tool_name="katana",
                tool_version="v1.8.0",
                status=ExecutionStatus.COMPLETED,
                target="http://127.0.0.1:8080/",
            )

        mock_exec.side_effect = fake_subprocess
        res = adapter.run(
            target="http://127.0.0.1:8080/",
            engagement_id="eng-123",
            scope_guard=guard,
            depth=2,
            concurrency=3,
        )
        assert res.status == ExecutionStatus.COMPLETED
        assert len(res.raw_records) == 1


def test_nmap_adapter_execution() -> None:
    adapter = NmapAdapter()

    guard = ScopeGuard(
        target_url="http://127.0.0.1/", allow_private_network=True, allowed_ports=[80, 443]
    )
    with patch.object(
        adapter,
        "check_availability",
        return_value=AdapterStatus(
            "nmap", "Nmap", available=True, version="7.94", path="/fake/nmap"
        ),
    ):
        # 1. Out of scope rejection
        res_blocked = adapter.run(
            target="unauthorized.evil.com",
            scope_guard=guard,
        )
        assert res_blocked.status == ExecutionStatus.FAILED

        # 2. Mock execution with sample XML output
        nmap_xml = """<?xml version="1.0"?>
        <nmaprun>
          <host>
            <ports>
              <port protocol="tcp" portid="443">
                <state state="open"/>
                <service name="https" product="nginx" version="1.18.0"/>
              </port>
            </ports>
          </host>
        </nmaprun>
        """
        with patch.object(adapter, "execute_subprocess") as mock_exec:
            from bountypilot.recon.base import ToolExecutionResult

            mock_res = ToolExecutionResult(
                tool_name="nmap",
                tool_version="7.94",
                status=ExecutionStatus.COMPLETED,
                target="127.0.0.1",
                stdout=nmap_xml,
            )
            mock_exec.return_value = mock_res

            res = adapter.run(
                target="127.0.0.1",
                engagement_id="eng-123",
                scope_guard=guard,
                ports=[443],
            )
            assert res.status == ExecutionStatus.COMPLETED
            assert "ports" in res.metadata
            assert len(res.metadata["ports"]) == 1
            port_entry = res.metadata["ports"][0]
            assert port_entry.port == 443
            assert port_entry.service_name == "https"
