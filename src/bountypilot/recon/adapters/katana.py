"""Adapter for ProjectDiscovery Katana web crawler and spidering CLI."""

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
from bountypilot.scope.guard import ScopeGuard

logger = logging.getLogger(__name__)


class KatanaAdapter(ToolAdapter):
    """
    Wraps the external ProjectDiscovery 'katana' CLI tool.

    Enforces:
    - Tested compatibility with Katana v1.1.0 - v1.8.x+.
    - Discovers routes, JavaScript-derived endpoints, query parameters, and forms.
    - ScopeGuard enforcement: out-of-scope discovered endpoints are filtered or flagged.
    - Non-destructive execution: forms are never automatically submitted.
    """

    def __init__(self, custom_path: str | None = None) -> None:
        super().__init__(
            binary_name="katana",
            display_name="ProjectDiscovery Katana",
            custom_path=custom_path,
            supported_versions="v1.1.0 - v1.8.x+",
            version_flag="-version",
            version_regex=r"katana\s+version\s+v?([0-9]+\.[0-9]+\.[0-9]+)|Current\s+Version:\s*v?([0-9]+\.[0-9]+\.[0-9]+)",
        )

    def run(
        self,
        target: str,
        engagement_id: str | None = None,
        scope_guard: ScopeGuard | None = None,
        depth: int = 3,
        concurrency: int = 5,
        crawl_timeout: float = 60.0,
        js_crawl: bool = True,
        cancel_event: threading.Event | None = None,
        **_kwargs: Any,
    ) -> ToolExecutionResult:
        """Execute Katana crawler against authorized target."""
        status_info = self.check_availability()
        if not status_info.available or not status_info.path:
            raise ToolNotFoundError(
                f"Cannot execute katana: {status_info.reason}. Use native Python crawler instead."
            )

        safe_timeout = AdapterSecurityEnforcer.clamp_timeout(crawl_timeout)

        # Preflight scope guard check
        if scope_guard:
            decision = scope_guard.validate_url(target)
            if not decision.is_allowed:
                return ToolExecutionResult(
                    tool_name=self.binary_name,
                    tool_version=status_info.version,
                    status=ExecutionStatus.FAILED,
                    target=target,
                    error_message=f"Target URL rejected by ScopeGuard: {decision.reason}",
                )

        cmd = [
            status_info.path,
            "-u",
            target,
            "-silent",
            "-jsonl",
            "-c",
            str(max(1, min(concurrency, 10))),
            "-d",
            str(max(1, min(depth, 5))),
            "-ct",
            f"{int(safe_timeout)}s",
            "-duc",
        ]

        if js_crawl:
            cmd.append("-jc")

        discovered_endpoints: list[EndpointRecord] = []
        raw_json_records: list[dict[str, Any]] = []

        def _handle_json_line(line: str) -> None:
            if not line.startswith("{"):
                return
            with contextlib.suppress(json.JSONDecodeError):
                record = json.loads(line)
                raw_json_records.append(record)
                if engagement_id and scope_guard:
                    endpoint = ToolOutputNormalizer.normalize_katana_record(
                        record=record,
                        engagement_id=engagement_id,
                        scope_guard=scope_guard,
                    )
                    if endpoint:
                        discovered_endpoints.append(endpoint)

        result = self.execute_subprocess(
            cmd=cmd,
            target=target,
            timeout=safe_timeout,
            cancel_event=cancel_event,
            line_callback=_handle_json_line,
        )

        result.raw_records = raw_json_records
        result.metadata["discovered_endpoints"] = discovered_endpoints
        result.metadata["endpoints_count"] = len(discovered_endpoints)
        return result
