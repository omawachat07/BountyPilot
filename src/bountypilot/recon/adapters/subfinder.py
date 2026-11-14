"""Adapter for ProjectDiscovery Subfinder passive subdomain discovery CLI (Phase 4A)."""

import contextlib
import json
import logging
import threading
from typing import Any

from bountypilot.core.exceptions import ToolNotFoundError
from bountypilot.recon.adapters.normalizer import ToolOutputNormalizer
from bountypilot.recon.adapters.security import AdapterSecurityEnforcer
from bountypilot.recon.base import ExecutionStatus, ToolAdapter, ToolExecutionResult
from bountypilot.recon.models import DiscoveredAsset
from bountypilot.scope.guard import ScopeGuard

logger = logging.getLogger(__name__)


class SubfinderAdapter(ToolAdapter):
    """
    Wraps the external ProjectDiscovery 'subfinder' CLI tool.

    Enforces:
    - Tested compatibility with Subfinder v2.6.0 - v2.17.x+.
    - Strictly PASSIVE discovery; never issues active DNS brute-force queries.
    - OPERATIONAL PRIVACY: Passive enumeration queries external third-party OSINT
      providers (e.g. AlienVault, Shodan, crt.sh), sending target domain names over
      public Internet APIs. Source controls (sources / exclude_sources / ct_only)
      are supported to restrict data transmission on confidential targets.
    - Extracts source provenance for each discovered asset.
    - Marks all discovered assets as UNVERIFIED.
    - Evaluates in-scope vs out-of-scope using ScopeGuard.
    """

    def __init__(self, custom_path: str | None = None) -> None:
        super().__init__(
            binary_name="subfinder",
            display_name="ProjectDiscovery Subfinder",
            custom_path=custom_path,
            supported_versions="v2.6.0 - v2.17.x+",
            version_flag="-version",
            version_regex=r"subfinder\s+version\s+v?([0-9]+\.[0-9]+\.[0-9]+)|Current\s+Version:\s*v?([0-9]+\.[0-9]+\.[0-9]+)",
        )

    def run(
        self,
        target: str,
        engagement_id: str | None = None,
        scope_guard: ScopeGuard | None = None,
        timeout: float = 60.0,
        cancel_event: threading.Event | None = None,
        provider_config: str | None = None,
        sources: list[str] | None = None,
        exclude_sources: list[str] | None = None,
        passive_source_mode: str = "all",
        **_kwargs: Any,
    ) -> ToolExecutionResult:
        """
        Execute passive subdomain enumeration against authorized apex domain.

        Security Note: Subfinder queries third-party public OSINT providers.
        To avoid broadcasting confidential target domains to third parties,
        set passive_source_mode="ct_only" (queries crt.sh only) or use the
        Native Python Engine.
        """
        status_info = self.check_availability()
        if not status_info.available or not status_info.path:
            raise ToolNotFoundError(
                f"Cannot execute subfinder: {status_info.reason}. Use native subdomain engine instead."
            )

        safe_timeout = AdapterSecurityEnforcer.clamp_timeout(timeout)

        # Build command args without shell interpolation
        cmd = [
            status_info.path,
            "-d",
            target,
            "-silent",
            "-json",
        ]

        if passive_source_mode == "ct_only":
            cmd.extend(["-s", "crtsh"])
        elif sources:
            cmd.extend(["-s", ",".join(sources)])
        else:
            cmd.append("-all")

        if exclude_sources:
            cmd.extend(["-es", ",".join(exclude_sources)])

        if provider_config:
            cmd.extend(["-pc", provider_config])

        discovered_assets: list[DiscoveredAsset] = []
        raw_json_records: list[dict[str, Any]] = []

        def _handle_json_line(line: str) -> None:
            if not line.startswith("{"):
                return
            with contextlib.suppress(json.JSONDecodeError):
                record = json.loads(line)
                raw_json_records.append(record)
                if engagement_id and scope_guard:
                    asset = ToolOutputNormalizer.normalize_subfinder_record(
                        record=record,
                        engagement_id=engagement_id,
                        apex_domain=target,
                        scope_guard=scope_guard,
                    )
                    if asset:
                        discovered_assets.append(asset)

        result = self.execute_subprocess(
            cmd=cmd,
            target=target,
            timeout=safe_timeout,
            cancel_event=cancel_event,
            line_callback=_handle_json_line,
        )

        result.raw_records = raw_json_records
        result.metadata["assets"] = discovered_assets
        result.metadata["assets_count"] = len(discovered_assets)

        if (
            result.status in (ExecutionStatus.FAILED, ExecutionStatus.TIMED_OUT)
            and discovered_assets
        ):
            result.status = ExecutionStatus.PARTIALLY_COMPLETED

        return result
