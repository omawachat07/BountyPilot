"""Adapter for ProjectDiscovery Naabu port scanner CLI (Phase 4A)."""

import contextlib
import json
import logging
import threading
from typing import Any

from bountypilot.core.exceptions import ProhibitedPortError, ToolNotFoundError
from bountypilot.recon.adapters.normalizer import ToolOutputNormalizer
from bountypilot.recon.adapters.security import MAX_PORT_BUDGET, AdapterSecurityEnforcer
from bountypilot.recon.base import ExecutionStatus, ToolAdapter, ToolExecutionResult
from bountypilot.recon.models import PortServiceInfo

logger = logging.getLogger(__name__)


class NaabuAdapter(ToolAdapter):
    """
    Wraps the external ProjectDiscovery 'naabu' port scanner binary.

    Enforces:
    - Tested compatibility with Naabu v2.1.0 - v2.7.x+.
    - Mandatory TCP CONNECT mode (-s c): non-root, unprivileged, and safe.
    - Strict port budget (max 100 ports).
    - Requires explicitly authorized ports; never expands to unconstrained scans.
    - Normalizes discovered open ports into PortScanResult models.
    """

    def __init__(self, custom_path: str | None = None) -> None:
        super().__init__(
            binary_name="naabu",
            display_name="ProjectDiscovery Naabu",
            custom_path=custom_path,
            supported_versions="v2.1.0 - v2.7.x+",
            version_flag="-version",
            version_regex=r"naabu\s+version\s+v?([0-9]+\.[0-9]+\.[0-9]+)|Current\s+Version:\s*v?([0-9]+\.[0-9]+\.[0-9]+)",
        )

    def run(
        self,
        target: str,
        engagement_id: str | None = None,
        ports: list[int] | None = None,
        rate_limit: int = 25,
        timeout: float = 30.0,
        cancel_event: threading.Event | None = None,
        **_kwargs: Any,
    ) -> ToolExecutionResult:
        """
        Execute safe TCP connect scan against authorized target and explicit port list.
        """
        status_info = self.check_availability()
        if not status_info.available or not status_info.path:
            raise ToolNotFoundError(
                f"Cannot execute naabu: {status_info.reason}. Use native BoundedPortScanner instead."
            )

        if not ports:
            raise ProhibitedPortError(
                "Naabu requires an explicit list of authorized ports. Automatic 65,535 port scanning is prohibited."
            )

        if len(ports) > MAX_PORT_BUDGET:
            raise ProhibitedPortError(
                f"Port list of {len(ports)} ports exceeds maximum safety budget of {MAX_PORT_BUDGET} ports."
            )

        safe_rate = int(AdapterSecurityEnforcer.clamp_rate_limit(rate_limit))
        safe_timeout = AdapterSecurityEnforcer.clamp_timeout(timeout)

        # Force unprivileged TCP CONNECT mode (-s c)
        cmd = [
            status_info.path,
            "-host",
            target,
            "-s",
            "c",
            "-silent",
            "-json",
            "-rate",
            str(safe_rate),
            "-p",
            ",".join(str(p) for p in ports),
            "-timeout",
            "1000",
        ]

        open_port_results: list[PortServiceInfo] = []
        raw_json_records: list[dict[str, Any]] = []

        def _handle_json_line(line: str) -> None:
            if not line.startswith("{"):
                return
            with contextlib.suppress(json.JSONDecodeError):
                record = json.loads(line)
                raw_json_records.append(record)
                if engagement_id:
                    port_res = ToolOutputNormalizer.normalize_naabu_record(record, engagement_id)
                    if port_res:
                        open_port_results.append(port_res)

        result = self.execute_subprocess(
            cmd=cmd,
            target=target,
            timeout=safe_timeout,
            cancel_event=cancel_event,
            line_callback=_handle_json_line,
        )

        result.raw_records = raw_json_records
        result.metadata["ports"] = open_port_results
        result.metadata["open_ports_count"] = len(open_port_results)

        if (
            result.status in (ExecutionStatus.FAILED, ExecutionStatus.TIMED_OUT)
            and open_port_results
        ):
            result.status = ExecutionStatus.PARTIALLY_COMPLETED

        return result
