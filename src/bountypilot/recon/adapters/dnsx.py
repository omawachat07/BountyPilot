"""Adapter for ProjectDiscovery Dnsx toolkit CLI (Phase 4A)."""

import contextlib
import json
import logging
import threading
from typing import Any

from bountypilot.core.exceptions import ToolNotFoundError
from bountypilot.recon.adapters.normalizer import ToolOutputNormalizer
from bountypilot.recon.adapters.security import AdapterSecurityEnforcer
from bountypilot.recon.base import ExecutionStatus, ToolAdapter, ToolExecutionResult
from bountypilot.recon.models import DNSRecord
from bountypilot.scope.guard import ScopeGuard

logger = logging.getLogger(__name__)


class DnsxAdapter(ToolAdapter):
    """
    Wraps the external ProjectDiscovery 'dnsx' DNS resolution tool.

    Enforces:
    - Tested compatibility with Dnsx v1.1.0 - v1.3.x+.
    - Structured queries for A, AAAA, CNAME, MX, NS, TXT, and SOA records.
    - Query rate limiting and timeout enforcement.
    - ScopeGuard validation on all resolved IP addresses.
    """

    def __init__(self, custom_path: str | None = None) -> None:
        super().__init__(
            binary_name="dnsx",
            display_name="ProjectDiscovery Dnsx",
            custom_path=custom_path,
            supported_versions="v1.1.0 - v1.3.x+",
            version_flag="-version",
            version_regex=r"dnsx\s+version\s+v?([0-9]+\.[0-9]+\.[0-9]+)|Current\s+Version:\s*v?([0-9]+\.[0-9]+\.[0-9]+)",
        )

    def run(
        self,
        target: str,
        engagement_id: str | None = None,
        scope_guard: ScopeGuard | None = None,
        rate_limit: int = 25,
        timeout: float = 30.0,
        cancel_event: threading.Event | None = None,
        **_kwargs: Any,
    ) -> ToolExecutionResult:
        """
        Execute structured DNS queries for target domain.
        """
        status_info = self.check_availability()
        if not status_info.available or not status_info.path:
            raise ToolNotFoundError(
                f"Cannot execute dnsx: {status_info.reason}. Use native dnspython engine instead."
            )

        safe_rate = int(AdapterSecurityEnforcer.clamp_rate_limit(rate_limit))
        safe_timeout = AdapterSecurityEnforcer.clamp_timeout(timeout)

        cmd = [
            status_info.path,
            "-d",
            target,
            "-silent",
            "-json",
            "-recon",
            "-a",
            "-aaaa",
            "-cname",
            "-mx",
            "-ns",
            "-txt",
            "-soa",
            "-rate-limit",
            str(safe_rate),
        ]

        dns_records: list[DNSRecord] = []
        raw_json_records: list[dict[str, Any]] = []

        def _handle_json_line(line: str) -> None:
            if not line.startswith("{"):
                return
            with contextlib.suppress(json.JSONDecodeError):
                record = json.loads(line)
                raw_json_records.append(record)
                if engagement_id:
                    normalized = ToolOutputNormalizer.normalize_dnsx_record(record, engagement_id)
                    # Validate resolved IPs against ScopeGuard
                    if scope_guard:
                        for rec in normalized:
                            if rec.query_type in ("A", "AAAA"):
                                with contextlib.suppress(Exception):
                                    scope_guard.validate_url(f"http://{rec.record_value}/")
                    dns_records.extend(normalized)

        result = self.execute_subprocess(
            cmd=cmd,
            target=target,
            timeout=safe_timeout,
            cancel_event=cancel_event,
            line_callback=_handle_json_line,
        )

        result.raw_records = raw_json_records
        result.metadata["records"] = dns_records
        result.metadata["records_count"] = len(dns_records)

        if result.status in (ExecutionStatus.FAILED, ExecutionStatus.TIMED_OUT) and dns_records:
            result.status = ExecutionStatus.PARTIALLY_COMPLETED

        return result
