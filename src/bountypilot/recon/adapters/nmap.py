"""Adapter for Nmap network and service detection CLI."""

import logging
import threading
import xml.etree.ElementTree as ET
from typing import Any

from bountypilot.core.exceptions import ToolNotFoundError
from bountypilot.recon.adapters.security import AdapterSecurityEnforcer
from bountypilot.recon.base import ExecutionStatus, ToolAdapter, ToolExecutionResult
from bountypilot.recon.models import PortServiceInfo
from bountypilot.scope.guard import ScopeGuard

logger = logging.getLogger(__name__)


class NmapAdapter(ToolAdapter):
    """
    Wraps the external Nmap CLI tool for authorized service and port assessment.

    Enforces:
    - Compatibility with Nmap 7.80 - 7.95+.
    - Safe unprivileged TCP Connect scanning (-sT) by default, requiring no admin or Npcap drivers.
    - Explicit authorized target and port restrictions.
    - Captures XML output directly from stdout (-oX -) without temp file leaks.
    """

    def __init__(self, custom_path: str | None = None) -> None:
        super().__init__(
            binary_name="nmap",
            display_name="Nmap Security Scanner",
            custom_path=custom_path,
            supported_versions="v7.80 - v7.99+",
            version_flag="--version",
            version_regex=r"Nmap\s+version\s+([0-9]+\.[0-9]+)",
        )

    def _build_command(
        self,
        exe_path: str,
        target_host: str,
        ports: list[int] | None = None,
        service_version_detection: bool = True,
    ) -> list[str]:
        """Construct safe, unprivileged Nmap CLI arguments."""
        port_spec = ",".join(str(p) for p in (ports or [80, 443, 8080, 8443]))
        cmd = [
            exe_path,
            "-sT",
            "-Pn",
            "-p",
            port_spec,
            "--open",
            "-T3",
            "-oX",
            "-",
        ]
        if service_version_detection:
            cmd.append("-sV")
        cmd.append(target_host)
        return cmd

    def run(
        self,
        target: str,
        engagement_id: str | None = None,
        scope_guard: ScopeGuard | None = None,
        ports: list[int] | None = None,
        service_version_detection: bool = True,
        timeout: float = 60.0,
        cancel_event: threading.Event | None = None,
        **_kwargs: Any,
    ) -> ToolExecutionResult:
        """Execute bounded Nmap TCP connect scan against authorized target."""
        status_info = self.check_availability()
        if not status_info.available or not status_info.path:
            raise ToolNotFoundError(
                f"Cannot execute nmap: {status_info.reason}. Use native port engine or Naabu instead."
            )

        safe_timeout = AdapterSecurityEnforcer.clamp_timeout(timeout)

        # Preflight scope guard check
        if scope_guard:
            dummy_url = f"http://{target}" if not target.startswith("http") else target
            decision = scope_guard.validate_url(dummy_url)
            if not decision.is_allowed:
                return ToolExecutionResult(
                    tool_name=self.binary_name,
                    tool_version=status_info.version,
                    status=ExecutionStatus.FAILED,
                    target=target,
                    error_message=f"Target rejected by ScopeGuard: {decision.reason}",
                )

        target_host = (
            target.replace("http://", "").replace("https://", "").split("/")[0].split(":")[0]
        )

        cmd = self._build_command(
            exe_path=status_info.path,
            target_host=target_host,
            ports=ports,
            service_version_detection=service_version_detection,
        )

        result = self.execute_subprocess(
            cmd=cmd,
            target=target_host,
            timeout=safe_timeout,
            cancel_event=cancel_event,
        )

        discovered_services: list[PortServiceInfo] = []
        if result.stdout and engagement_id:
            try:
                root = ET.fromstring(result.stdout)
                for host_el in root.findall("host"):
                    # Find IP
                    ip_addr = target_host
                    addr_el = host_el.find("address[@addrtype='ipv4']")
                    if addr_el is not None and "addr" in addr_el.attrib:
                        ip_addr = addr_el.attrib["addr"]

                    ports_el = host_el.find("ports")
                    if ports_el is not None:
                        for p_el in ports_el.findall("port"):
                            port_id = int(p_el.attrib.get("portid", 0))
                            protocol = p_el.attrib.get("protocol", "tcp")
                            state_el = p_el.find("state")
                            state = (
                                state_el.attrib.get("state", "open")
                                if state_el is not None
                                else "open"
                            )

                            svc_el = p_el.find("service")
                            svc_name = (
                                svc_el.attrib.get("name", "unknown")
                                if svc_el is not None
                                else "unknown"
                            )
                            product = svc_el.attrib.get("product", "") if svc_el is not None else ""
                            version = svc_el.attrib.get("version", "") if svc_el is not None else ""
                            banner = f"{product} {version}".strip() or None

                            srv = PortServiceInfo(
                                engagement_id=engagement_id,
                                hostname=target_host,
                                ip_address=ip_addr,
                                port=port_id,
                                protocol=protocol,
                                state=state,
                                service_name=svc_name,
                                banner=banner,
                                probe_evidence="Nmap unprivileged TCP Connect probe (-sT -sV)",
                            )
                            discovered_services.append(srv)
            except Exception as exc:
                logger.debug("Failed to parse Nmap XML output: %s", exc)

        result.metadata["ports"] = discovered_services
        result.metadata["ports_count"] = len(discovered_services)
        return result
