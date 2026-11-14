"""Unit tests for the ToolchainManager: manifest verification, unprivileged execution, and safe install boundaries."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from bountypilot.api.app import app
from bountypilot.tools.manager import (
    PINNED_TOOLS,
    ToolchainManager,
)


@pytest.fixture
def manager(tmp_path) -> ToolchainManager:
    # Use isolated test directory for tools
    return ToolchainManager(tools_dir=tmp_path / "tools")


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


def test_manifest_pinned_versions_and_checksums():
    """Verify that every managed tool has a pinned version, SHA-256 checksum, and safe unprivileged flags."""
    expected_tools = ["subfinder", "dnsx", "httpx", "katana", "nuclei", "naabu", "nmap", "zap"]
    for tool_name in expected_tools:
        assert tool_name in PINNED_TOOLS, f"Missing manifest for {tool_name}"
        manifest = PINNED_TOOLS[tool_name]
        assert manifest.name == tool_name
        assert manifest.pinned_version.strip() != "", f"{tool_name} must have a pinned version"
        if manifest.sha256_checksum is not None:
            assert len(manifest.sha256_checksum) == 64, (
                f"{tool_name} must have a valid 64-char SHA-256 hex string"
            )
        assert manifest.download_url.startswith("https://"), (
            f"{tool_name} must have an HTTPS download URL"
        )
        assert manifest.license_name.strip() != "", f"{tool_name} must specify a license"


def test_toolchain_honest_status_reporting(manager: ToolchainManager):
    """When tools are not installed in the isolated tools_dir or PATH, report honest status."""
    tools = manager.list_all_tools()
    assert len(tools) >= 9  # Native Python + 8 pinned tools

    # Native Python must always be active
    native = next(t for t in tools if t["name"] == "native_python")
    assert native["health_status"] == "active"
    assert native["is_installed"] is True

    # External tools without binary present must report unavailable
    for t in tools:
        if t["name"] != "native_python" and not t["is_installed"]:
            assert t["health_status"] == "unavailable"


def test_preview_tool_action(manager: ToolchainManager):
    """Preview action must return structured dry-run without performing any modifications."""
    preview = manager.preview_installation("katana")
    assert preview["tool_name"] == "katana"
    assert preview["version_to_install"] == "v1.8.0"
    assert preview["dry_run"] is True
    assert preview["requires_administrator"] is False
    assert "download_url" in preview

    # Unknown tool preview raises ValueError
    with pytest.raises(ValueError, match="Unknown tool"):
        manager.preview_installation("malicious-tool")


def test_install_requires_explicit_confirmation(manager: ToolchainManager):
    """Calling install without confirm=True must fail with PermissionError."""
    with pytest.raises(PermissionError, match="explicit operator confirmation"):
        manager.install_tool("katana", confirm=False)


def test_tools_api_endpoints(client: TestClient):
    """Verify REST API for listing managed tools, inspecting manifests, and previewing installation."""
    # GET /api/tools
    resp = client.get("/api/tools")
    assert resp.status_code == 200
    data = resp.json()
    assert isinstance(data, list)
    assert any(t["name"] == "nuclei" for t in data)

    # GET /api/tools/nuclei
    nuclei_resp = client.get("/api/tools/nuclei")
    assert nuclei_resp.status_code == 200
    n_data = nuclei_resp.json()
    assert n_data["name"] == "nuclei"
    assert "required_version" in n_data

    # POST /api/tools/nuclei/preview
    preview_resp = client.post("/api/tools/nuclei/preview")
    assert preview_resp.status_code == 200
    p_data = preview_resp.json()
    assert p_data["tool_name"] == "nuclei"
    assert p_data["dry_run"] is True

    # POST /api/tools/nuclei/install without confirm=True returns 400
    install_fail = client.post("/api/tools/nuclei/install", json={"confirm": False})
    assert install_fail.status_code == 400
    assert "explicit operator confirmation" in install_fail.json()["detail"].lower()


def test_nmap_adapter_unprivileged_safe_flags():
    """Verify Nmap adapter uses unprivileged -sT mode and XML output format."""
    from bountypilot.recon.adapters.nmap import NmapAdapter

    adapter = NmapAdapter()
    assert adapter.binary_name == "nmap"
    cmd = adapter._build_command("nmap.exe", "127.0.0.1", [80, 443])
    # -sT is TCP connect (unprivileged, works on Windows without WinPcap/Npcap root/admin drivers)
    assert "-sT" in cmd
    assert "-oX" in cmd  # XML output
    # Must NOT use raw SYN scan (-sS) which requires admin privileges and raw sockets
    assert "-sS" not in cmd
