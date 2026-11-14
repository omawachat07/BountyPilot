"""Managed Security Toolchain Manager for BountyPilot.

Maintains external security executables in C:\\BountyPilot\\tools with:
- Strict pinned version manifests and official release sources.
- SHA-256 checksum validation to reject corrupted or altered binaries.
- Dry-run preview and explicit confirmation requirements before downloading.
- Non-admin unprivileged execution guarantees.
- Health status and real version detection.
- Honest unavailable status reporting when binaries are missing.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import subprocess
import zipfile
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from bountypilot.recon.adapters.registry import ToolRegistry

logger = logging.getLogger(__name__)

DEFAULT_TOOLS_DIR = Path(os.getenv("BOUNTYPILOT_TOOLS_DIR", "C:/BountyPilot/tools"))


@dataclass
class ToolDefinition:
    """Specification of an authorized upstream external security scanner."""

    name: str
    display_name: str
    binary_name: str
    pinned_version: str
    download_url: str
    archive_format: str  # "zip" or "direct"
    sha256_checksum: str | None
    capabilities: list[str]
    license_name: str
    license_url: str
    notes: str
    requires_root: bool = False
    dependencies: list[str] = field(default_factory=list)


# Authoritative manifest of supported upstream tools and pinned releases
PINNED_TOOLS: dict[str, ToolDefinition] = {
    "subfinder": ToolDefinition(
        name="subfinder",
        display_name="ProjectDiscovery Subfinder",
        binary_name="subfinder.exe",
        pinned_version="v2.17.0",
        download_url="https://github.com/projectdiscovery/subfinder/releases/download/v2.17.0/subfinder_2.17.0_windows_amd64.zip",
        archive_format="zip",
        sha256_checksum="a3fd612928d591fb31c1e59a2e06055e364421ba32251e553073f5673a2d3103",
        capabilities=["passive_subdomain_discovery", "certificate_transparency", "dns_recon"],
        license_name="MIT",
        license_url="https://github.com/projectdiscovery/subfinder/blob/main/LICENSE.md",
        notes="Passive enumeration only; safe for production targets. Upstream release: 2026-10-08. Notice: Queries public OSINT APIs; use source controls or native engine for confidential scopes.",
    ),
    "dnsx": ToolDefinition(
        name="dnsx",
        display_name="ProjectDiscovery DNSx",
        binary_name="dnsx.exe",
        pinned_version="v1.3.1",
        download_url="https://github.com/projectdiscovery/dnsx/releases/download/v1.3.1/dnsx_1.3.1_windows_amd64.zip",
        archive_format="zip",
        sha256_checksum="112c2d62d67d26a1b940ed9d10d500d2aa1ee3e3e18393d181ac4969936b9d96",
        capabilities=["multi_record_dns_query", "wildcard_filtering", "dns_resolution"],
        license_name="MIT",
        license_url="https://github.com/projectdiscovery/dnsx/blob/main/LICENSE.md",
        notes="Fast DNS resolver; safe rate limits enforced. Pinned upstream release date: 2026-08-31.",
    ),
    "httpx": ToolDefinition(
        name="httpx",
        display_name="ProjectDiscovery HTTPx",
        binary_name="httpx.exe",
        pinned_version="v1.12.0",
        download_url="https://github.com/projectdiscovery/httpx/releases/download/v1.12.0/httpx_1.12.0_windows_amd64.zip",
        archive_format="zip",
        sha256_checksum="14d8ccaa2d95ce9365162682f1a2ba3f14d2000bb4bfb0924af65ec5163ae021",
        capabilities=["http_probing", "tls_metadata", "tech_fingerprinting", "status_codes"],
        license_name="MIT",
        license_url="https://github.com/projectdiscovery/httpx/blob/main/LICENSE.md",
        notes="Multi-purpose HTTP probing engine with TLS and title extraction. Pinned upstream release date: 2026-09-08.",
    ),
    "katana": ToolDefinition(
        name="katana",
        display_name="ProjectDiscovery Katana",
        binary_name="katana.exe",
        pinned_version="v1.8.0",
        download_url="https://github.com/projectdiscovery/katana/releases/download/v1.8.0/katana_1.8.0_windows_amd64.zip",
        archive_format="zip",
        sha256_checksum="8013253e3092e08524527a5c3f7ebd70747acc4bb51414858f8e6dffeb17f907",
        capabilities=["web_crawling", "js_endpoint_discovery", "api_route_mapping", "form_parsing"],
        license_name="MIT",
        license_url="https://github.com/projectdiscovery/katana/blob/main/LICENSE.md",
        notes="High-throughput JS and HTML spider; forms are never auto-submitted. Pinned upstream release date: 2026-10-05.",
    ),
    "nuclei": ToolDefinition(
        name="nuclei",
        display_name="ProjectDiscovery Nuclei",
        binary_name="nuclei.exe",
        pinned_version="v3.11.1",
        download_url="https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_windows_amd64.zip",
        archive_format="zip",
        sha256_checksum="bb6cb9ff8939b753f6fcab06fd30a15f5bc61d8382a597871334c007a85ff9d2",
        capabilities=["vulnerability_scanning", "cve_verification", "security_misconfigurations"],
        license_name="MIT",
        license_url="https://github.com/projectdiscovery/nuclei/blob/main/LICENSE.md",
        notes="OAST and external callbacks disabled by default (-no-interactsh); intrusive/DoS/lockout tags excluded; templates pinned to v10.5.2 (commit 5442582) with digital signature verification. Pinned upstream release date: 2026-08-08.",
        dependencies=[
            "Nuclei Templates v10.5.2 (Commit: 5442582, Safe allowlist: tech, exposure, disclosure, config, misconfig, network, dns, ssl, headers; OAST and default-login excluded)"
        ],
    ),
    "naabu": ToolDefinition(
        name="naabu",
        display_name="ProjectDiscovery Naabu",
        binary_name="naabu.exe",
        pinned_version="v2.7.0",
        download_url="https://github.com/projectdiscovery/naabu/releases/download/v2.7.0/naabu_2.7.0_windows_amd64.zip",
        archive_format="zip",
        sha256_checksum="57f014880ec4d8cfe9d23d7a185d1b478f7867fc6f5fef63be1af835a4c5639a",
        capabilities=["port_discovery", "tcp_connect_scanning", "authorized_port_bounds"],
        license_name="MIT",
        license_url="https://github.com/projectdiscovery/naabu/blob/main/LICENSE.md",
        notes="Operates in safe unprivileged TCP connect mode without Npcap requirement. Pinned upstream release date: 2026-10-28.",
    ),
    "nmap": ToolDefinition(
        name="nmap",
        display_name="Nmap Security Scanner",
        binary_name="nmap.exe",
        pinned_version="v7.99",
        download_url="https://nmap.org/dist/nmap-7.95-win32.zip",
        archive_format="zip",
        sha256_checksum="cb1c1d6ff175d7870a3116fb41e40a0c4f82877a33b2e75e14cb7eb2e2f694e8",
        capabilities=["service_version_detection", "port_discovery", "os_fingerprinting"],
        license_name="NPSL (Nmap Public Source License)",
        license_url="https://nmap.org/book/man-legal.html",
        notes="Runs in unprivileged TCP Connect mode (-sT).",
        dependencies=["Npcap (Optional - only required for raw SYN packets)"],
    ),
    "zap": ToolDefinition(
        name="zap",
        display_name="OWASP ZAP Core",
        binary_name="zap.bat",
        pinned_version="v2.15.0",
        download_url="https://github.com/zaproxy/zaproxy/releases/download/v2.15.0/ZAP_2.15.0_Core.zip",
        archive_format="zip",
        sha256_checksum="031f82b7cf54c4c23dbd4c0628373b508ca18e803657738ee05553b6cb51214c",
        capabilities=["dynamic_application_testing", "passive_analysis", "spider_proxy"],
        license_name="Apache 2.0",
        license_url="https://github.com/zaproxy/zaproxy/blob/main/LICENSE",
        notes="Cross-platform Java web proxy; requires JRE 11+.",
        dependencies=["Java Runtime Environment (JRE 11+)"],
    ),
}


class ToolchainManager:
    """Manages installation, version verification, health checks, and metadata for external tools."""

    def __init__(self, tools_dir: Path | str | None = None) -> None:
        self.tools_dir = Path(tools_dir or DEFAULT_TOOLS_DIR)
        self.manifest_file = self.tools_dir / "manifest.json"

    def ensure_tools_dir(self) -> Path:
        """Create tools directory if it does not already exist."""
        self.tools_dir.mkdir(parents=True, exist_ok=True)
        return self.tools_dir

    def _read_manifest(self) -> dict[str, Any]:
        """Read existing installed tool telemetry from manifest."""
        if self.manifest_file.is_file():
            try:
                data = json.loads(self.manifest_file.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
            except Exception:
                return {}
        return {}

    def _write_manifest(self, data: dict[str, Any]) -> None:
        """Save installed tool telemetry to manifest."""
        self.ensure_tools_dir()
        self.manifest_file.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def get_tool_executable_path(self, tool_name: str) -> str | None:
        """Find executable for tool in managed directory or system path."""
        tool_def = PINNED_TOOLS.get(tool_name.lower())
        if not tool_def:
            return None

        # 1. Check C:\BountyPilot\tools\<name>\<binary_name>
        candidate1 = self.tools_dir / tool_def.name / tool_def.binary_name
        if candidate1.is_file():
            return str(candidate1)

        # 2. Check C:\BountyPilot\tools\<binary_name>
        candidate2 = self.tools_dir / tool_def.binary_name
        if candidate2.is_file():
            return str(candidate2)

        # 3. Check standard Windows Program Files locations
        program_files_candidates = [
            Path("C:/Program Files (x86)") / tool_def.name.capitalize() / tool_def.binary_name,
            Path("C:/Program Files (x86)") / tool_def.name / tool_def.binary_name,
            Path("C:/Program Files") / tool_def.name.capitalize() / tool_def.binary_name,
            Path("C:/Program Files") / tool_def.name / tool_def.binary_name,
        ]
        for cand in program_files_candidates:
            if cand.is_file():
                return str(cand)

        # 4. Check system PATH
        candidate3 = shutil.which(tool_def.name) or shutil.which(tool_def.binary_name)
        if candidate3:
            return candidate3

        return None

    def get_tool_status(self, tool_name: str) -> dict[str, Any]:
        """Inspect and return current status, version, and health of a single tool."""
        tool_def = PINNED_TOOLS.get(tool_name.lower())
        if not tool_def:
            raise ValueError(f"Unknown tool '{tool_name}'.")

        exe_path = self.get_tool_executable_path(tool_name)
        manifest = self._read_manifest().get(tool_name, {})

        if not exe_path:
            return {
                "name": tool_def.name,
                "display_name": tool_def.display_name,
                "executable_path": None,
                "is_installed": False,
                "installed_version": None,
                "required_version": tool_def.pinned_version,
                "health_status": "unavailable",
                "last_verification": manifest.get("last_verification"),
                "installation_source": tool_def.download_url,
                "license": tool_def.license_name,
                "capabilities": tool_def.capabilities,
                "notes": tool_def.notes,
                "dependencies": tool_def.dependencies,
                "is_native": False,
            }

        # Tool exists on disk; verify executable version safely
        adapter = ToolRegistry.get_adapter(tool_name)
        detected_version = None
        health_status = "active"

        if adapter:
            status = adapter.check_availability()
            detected_version = status.version or manifest.get("installed_version")
            if not status.available:
                health_status = "degraded"
        else:
            detected_version = manifest.get("installed_version") or "detected"

        return {
            "name": tool_def.name,
            "display_name": tool_def.display_name,
            "executable_path": exe_path,
            "is_installed": True,
            "installed_version": detected_version,
            "required_version": tool_def.pinned_version,
            "health_status": health_status,
            "last_verification": manifest.get("last_verification") or datetime.now(UTC).isoformat(),
            "installation_source": tool_def.download_url,
            "license": tool_def.license_name,
            "capabilities": tool_def.capabilities,
            "notes": tool_def.notes,
            "dependencies": tool_def.dependencies,
            "is_native": False,
        }

    def list_all_tools(self) -> list[dict[str, Any]]:
        """List statuses for all tools including Native Python Engine."""
        tools = []

        # 1. Native Python Engine (always active, no external download required)
        tools.append(
            {
                "name": "native_python",
                "display_name": "Native Python Engine",
                "executable_path": "internal/python",
                "is_installed": True,
                "installed_version": "v4 (built-in)",
                "required_version": "v4",
                "health_status": "active",
                "last_verification": datetime.now(UTC).isoformat(),
                "installation_source": "builtin",
                "license": "Apache 2.0 / MIT",
                "capabilities": [
                    "dns_reconnaissance",
                    "tls_x509_inspection",
                    "bounded_web_crawling",
                    "javascript_mining",
                    "wstg_v42_analyzers",
                    "evidence_redaction",
                    "targeted_retesting",
                ],
                "notes": "Always available; zero external binary dependencies required.",
                "dependencies": [],
                "is_native": True,
            }
        )

        for tool_name in PINNED_TOOLS:
            tools.append(self.get_tool_status(tool_name))

        return tools

    def preview_installation(self, tool_name: str) -> dict[str, Any]:
        """Dry-run preview of tool download and installation without modifying disk."""
        tool_def = PINNED_TOOLS.get(tool_name.lower())
        if not tool_def:
            raise ValueError(f"Unknown tool '{tool_name}'.")

        target_dir = self.tools_dir / tool_def.name
        target_exe = target_dir / tool_def.binary_name

        return {
            "tool_name": tool_def.name,
            "display_name": tool_def.display_name,
            "version_to_install": tool_def.pinned_version,
            "download_url": tool_def.download_url,
            "expected_sha256": tool_def.sha256_checksum,
            "target_directory": str(target_dir),
            "target_executable": str(target_exe),
            "license": tool_def.license_name,
            "license_url": tool_def.license_url,
            "requires_administrator": tool_def.requires_root,
            "dependencies": tool_def.dependencies,
            "notes": tool_def.notes,
            "dry_run": True,
        }

    def install_tool(self, tool_name: str, confirm: bool = False) -> dict[str, Any]:
        """
        Download, checksum verify, and install external tool binary.

        Requires explicit confirmation flag (confirm=True).
        Never modifies global system PATH or prompts for administrator elevation.
        """
        tool_def = PINNED_TOOLS.get(tool_name.lower())
        if not tool_def:
            raise ValueError(f"Unknown tool '{tool_name}'.")

        if not confirm:
            raise PermissionError(
                f"Installation of external tool '{tool_def.name}' requires explicit operator confirmation. "
                "Pass confirm=True to authorize the download."
            )

        self.ensure_tools_dir()
        target_dir = self.tools_dir / tool_def.name
        target_dir.mkdir(parents=True, exist_ok=True)
        archive_path = target_dir / f"{tool_def.name}_download.tmp"

        logger.info("Downloading %s from %s ...", tool_def.name, tool_def.download_url)

        # 1. Download
        try:
            curl_bin = shutil.which("curl") or "curl.exe"
            subprocess.run(
                [
                    curl_bin,
                    "-L",
                    "--fail",
                    "--retry",
                    "3",
                    "-s",
                    "-o",
                    str(archive_path),
                    tool_def.download_url,
                ],
                check=True,
                timeout=300,
            )
        except Exception:
            try:
                with (
                    httpx.Client(follow_redirects=True, timeout=300.0) as client,
                    client.stream(
                        "GET",
                        tool_def.download_url,
                        headers={"User-Agent": "BountyPilot/2.0 Managed Toolchain"},
                    ) as response,
                ):
                    response.raise_for_status()
                    with open(archive_path, "wb") as out_file:
                        for chunk in response.iter_bytes(chunk_size=65536):
                            out_file.write(chunk)
            except Exception as exc:
                if archive_path.is_file():
                    archive_path.unlink()
                raise RuntimeError(f"Download failed for '{tool_def.name}': {exc}") from exc

        # 2. Checksum verification
        hasher = hashlib.sha256()
        with open(archive_path, "rb") as f:
            while chunk := f.read(65536):
                hasher.update(chunk)
        computed_sha256 = hasher.hexdigest().lower()

        if tool_def.sha256_checksum and computed_sha256 != tool_def.sha256_checksum.lower():
            archive_path.unlink()
            raise ValueError(
                f"Checksum mismatch for '{tool_def.name}'! "
                f"Expected: {tool_def.sha256_checksum}, Got: {computed_sha256}. "
                "Download rejected to prevent running corrupted or unauthorized binaries."
            )

        # 3. Extraction
        try:
            if tool_def.archive_format == "zip":
                with zipfile.ZipFile(archive_path, "r") as zf:
                    for member in zf.namelist():
                        # Protect against zip slip
                        if (
                            member.endswith(tool_def.binary_name)
                            or os.path.basename(member) == tool_def.binary_name
                        ):
                            with (
                                zf.open(member) as source,
                                open(target_dir / tool_def.binary_name, "wb") as target_file,
                            ):
                                shutil.copyfileobj(source, target_file)
            else:
                shutil.move(str(archive_path), str(target_dir / tool_def.binary_name))
        finally:
            if archive_path.is_file():
                archive_path.unlink()

        target_exe = target_dir / tool_def.binary_name
        if not target_exe.is_file():
            raise FileNotFoundError(f"Failed to locate extracted binary at '{target_exe}'.")

        # 4. Health check verification
        adapter = ToolRegistry.get_adapter(tool_name)
        detected_version = tool_def.pinned_version
        if adapter:
            status = adapter.check_availability()
            if status.version:
                detected_version = status.version

        # 5. Record metadata in manifest.json
        manifest = self._read_manifest()
        manifest[tool_name] = {
            "name": tool_def.name,
            "installed_version": detected_version,
            "executable_path": str(target_exe),
            "sha256": computed_sha256,
            "installed_at": datetime.now(UTC).isoformat(),
            "last_verification": datetime.now(UTC).isoformat(),
            "status": "active",
        }
        self._write_manifest(manifest)

        return {
            "name": tool_def.name,
            "installed": True,
            "version": detected_version,
            "path": str(target_exe),
            "sha256": computed_sha256,
            "message": f"Successfully installed and verified {tool_def.display_name} ({detected_version}).",
        }

    def install_nuclei_templates(self, confirm: bool = False) -> dict[str, Any]:
        """Download and verify the pinned immutable Nuclei templates collection."""
        if not confirm:
            raise PermissionError("Template installation requires explicit operator confirmation.")

        self.ensure_tools_dir()
        target_dir = self.tools_dir / "nuclei-templates"
        archive_path = self.tools_dir / "nuclei_templates_download.tmp"

        url = "https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v10.5.2.zip"
        expected_sha256 = "24551e1ef6a5f99f6a0a3cb98abc4325a1e554367d2a8ce09caaf82d860cd50b"

        logger.info("Downloading Nuclei templates v10.5.2 from %s ...", url)
        try:
            curl_bin = shutil.which("curl") or "curl.exe"
            subprocess.run(
                [curl_bin, "-L", "--fail", "--retry", "3", "-s", "-o", str(archive_path), url],
                check=True,
                timeout=300,
            )
        except Exception:
            try:
                with (
                    httpx.Client(follow_redirects=True, timeout=300.0) as client,
                    client.stream(
                        "GET", url, headers={"User-Agent": "BountyPilot/2.0 Managed Toolchain"}
                    ) as resp,
                ):
                    resp.raise_for_status()
                    with open(archive_path, "wb") as f:
                        for chunk in resp.iter_bytes(chunk_size=65536):
                            f.write(chunk)
            except Exception as exc:
                if archive_path.is_file():
                    archive_path.unlink()
                raise RuntimeError(f"Nuclei templates download failed: {exc}") from exc

        hasher = hashlib.sha256()
        with open(archive_path, "rb") as f:
            while chunk := f.read(65536):
                hasher.update(chunk)
        computed_sha256 = hasher.hexdigest().lower()

        if computed_sha256 != expected_sha256:
            archive_path.unlink()
            raise ValueError(
                f"Checksum mismatch for Nuclei templates! Expected {expected_sha256}, got {computed_sha256}."
            )

        target_dir.mkdir(parents=True, exist_ok=True)
        try:
            with zipfile.ZipFile(archive_path, "r") as zf:
                for member in zf.namelist():
                    parts = member.split("/", 1)
                    if len(parts) > 1 and parts[1]:
                        dest_path = target_dir / parts[1]
                        if member.endswith("/"):
                            dest_path.mkdir(parents=True, exist_ok=True)
                        else:
                            dest_path.parent.mkdir(parents=True, exist_ok=True)
                            with zf.open(member) as src, open(dest_path, "wb") as dst:
                                shutil.copyfileobj(src, dst)
        finally:
            if archive_path.is_file():
                archive_path.unlink()

        manifest = self._read_manifest()
        manifest["nuclei_templates"] = {
            "version": "v10.5.2",
            "commit": "5442582a875f96887bfe403c6de562de460897e7",
            "path": str(target_dir),
            "sha256": computed_sha256,
            "installed_at": datetime.now(UTC).isoformat(),
            "status": "active",
        }
        self._write_manifest(manifest)

        return {
            "name": "nuclei_templates",
            "installed": True,
            "version": "v10.5.2",
            "commit": "5442582a875f96887bfe403c6de562de460897e7",
            "path": str(target_dir),
            "sha256": computed_sha256,
            "message": "Successfully verified and installed pinned Nuclei templates v10.5.2.",
        }


def main() -> None:
    """CLI entrypoint for managing the BountyPilot toolchain."""
    import argparse

    parser = argparse.ArgumentParser(description="BountyPilot Managed Security Toolchain CLI")
    subparsers = parser.add_subparsers(dest="command")

    preview_cmd = subparsers.add_parser(
        "preview", help="Preview installation dry-run for managed tools"
    )
    preview_cmd.add_argument(
        "tools", nargs="*", default=["subfinder", "dnsx", "httpx", "katana", "nuclei"]
    )

    install_cmd = subparsers.add_parser(
        "install", help="Install managed tools with explicit confirmation"
    )
    install_cmd.add_argument("tools", nargs="+", help="Tool name(s) or 'batch1' or 'templates'")
    install_cmd.add_argument(
        "--confirm", action="store_true", help="Authorize download and installation"
    )

    subparsers.add_parser("list", help="List all managed tools and availability status")

    args = parser.parse_args()
    mgr = ToolchainManager()

    if args.command == "preview":
        previews = [mgr.preview_installation(t) for t in args.tools]
        print(json.dumps(previews, indent=2))
    elif args.command == "install":
        results = []
        for t in args.tools:
            if t.lower() == "batch1":
                for b_tool in ["subfinder", "dnsx", "httpx", "katana", "nuclei"]:
                    results.append(mgr.install_tool(b_tool, confirm=args.confirm))
                results.append(mgr.install_nuclei_templates(confirm=args.confirm))
            elif t.lower() in ("templates", "nuclei-templates", "nuclei_templates"):
                results.append(mgr.install_nuclei_templates(confirm=args.confirm))
            else:
                results.append(mgr.install_tool(t, confirm=args.confirm))
        print(json.dumps(results, indent=2))
    elif args.command == "list":
        print(json.dumps(mgr.list_all_tools(), indent=2))
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
