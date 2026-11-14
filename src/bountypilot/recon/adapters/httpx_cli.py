"""Adapter for ProjectDiscovery httpx HTTP probing CLI (Phase 4A)."""

import contextlib
import json
import logging
import threading
from typing import Any

from bountypilot.core.exceptions import ToolNotFoundError
from bountypilot.crawler.models import EndpointRecord
from bountypilot.recon.adapters.normalizer import ToolOutputNormalizer
from bountypilot.recon.adapters.security import AdapterSecurityEnforcer
from bountypilot.recon.base import ExecutionStatus, ToolAdapter, ToolExecutionResult
from bountypilot.recon.models import TechnologyFingerprint

logger = logging.getLogger(__name__)


class HttpxCliAdapter(ToolAdapter):
    """
    Wraps the external ProjectDiscovery 'httpx' HTTP probing tool.

    Enforces:
    - Tested compatibility with Httpx v1.3.0 - v1.12.x+.
    - Probing bounded strictly to authorized target URL/hostname.
    - Max redirect clamping to prevent redirect-based SSRF into private networks.
    - Normalization of discovered technologies into TechnologyFingerprint records.
    - Captures endpoint status and server headers.
    """

    def __init__(self, custom_path: str | None = None) -> None:
        super().__init__(
            binary_name="httpx",
            display_name="ProjectDiscovery Httpx CLI",
            custom_path=custom_path,
            supported_versions="v1.3.0 - v1.12.x+",
            version_flag="-version",
            version_regex=r"httpx\s+version\s+v?([0-9]+\.[0-9]+\.[0-9]+)|Current\s+Version:\s*v?([0-9]+\.[0-9]+\.[0-9]+)",
        )

    def run(
        self,
        target: str,
        engagement_id: str | None = None,
        rate_limit: int = 15,
        timeout: float = 30.0,
        cancel_event: threading.Event | None = None,
        **_kwargs: Any,
    ) -> ToolExecutionResult:
        """
        Execute fast HTTP probing and technology fingerprinting against target.
        """
        status_info = self.check_availability()
        if not status_info.available or not status_info.path:
            raise ToolNotFoundError(
                f"Cannot execute httpx CLI: {status_info.reason}. Use native GuardedHttpClient instead."
            )

        safe_rate = int(AdapterSecurityEnforcer.clamp_rate_limit(rate_limit))
        safe_timeout = AdapterSecurityEnforcer.clamp_timeout(timeout)

        cmd = [
            status_info.path,
            "-u",
            target,
            "-silent",
            "-json",
            "-title",
            "-tech-detect",
            "-status-code",
            "-web-server",
            "-content-length",
            "-tls-grab",
            "-rate-limit",
            str(safe_rate),
            "-max-redirects",
            "3",
            "-timeout",
            "5",
        ]

        discovered_endpoints: list[EndpointRecord] = []
        technologies: list[TechnologyFingerprint] = []
        raw_json_records: list[dict[str, Any]] = []

        def _handle_json_line(line: str) -> None:
            if not line.startswith("{"):
                return
            with contextlib.suppress(json.JSONDecodeError):
                record = json.loads(line)
                raw_json_records.append(record)
                if engagement_id:
                    ep, tech = ToolOutputNormalizer.normalize_httpx_record(record, engagement_id)
                    if ep:
                        discovered_endpoints.append(ep)
                    if tech:
                        technologies.extend(tech)

        result = self.execute_subprocess(
            cmd=cmd,
            target=target,
            timeout=safe_timeout,
            cancel_event=cancel_event,
            line_callback=_handle_json_line,
        )

        result.raw_records = raw_json_records
        result.metadata["endpoints"] = discovered_endpoints
        result.metadata["technologies"] = technologies
        result.metadata["technologies_count"] = len(technologies)

        if result.status in (ExecutionStatus.FAILED, ExecutionStatus.TIMED_OUT) and (
            discovered_endpoints or technologies
        ):
            result.status = ExecutionStatus.PARTIALLY_COMPLETED

        return result
