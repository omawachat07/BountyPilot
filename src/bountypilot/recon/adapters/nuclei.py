"""Adapter for ProjectDiscovery Nuclei vulnerability scanner CLI (Phase 4A)."""

import contextlib
import json
import logging
import threading
from dataclasses import dataclass, field
from typing import Any

from bountypilot.core.exceptions import ToolNotFoundError
from bountypilot.findings.models import Finding
from bountypilot.recon.adapters.normalizer import ToolOutputNormalizer
from bountypilot.recon.adapters.security import AdapterSecurityEnforcer
from bountypilot.recon.base import ExecutionStatus, ToolAdapter, ToolExecutionResult

logger = logging.getLogger(__name__)

# Strict policy excluding destructive, DoS, brute-force, account-lockout, and OAST templates
DEFAULT_EXCLUDED_TAGS = (
    "dos",
    "fuzz",
    "fuzzing",
    "intrusive",
    "rce",
    "destructive",
    "takeover",
    "sqli",
    "sqli-blind-time",
    "xss-stored",
    "upload",
    "default-login",
    "bruteforce",
    "oast",
    "interactsh",
)

DEFAULT_ALLOWED_SEVERITIES = ("info", "low", "medium", "high")

# Explicit reviewed safe template tags (non-destructive passive checks, zero account-lockout risk)
DEFAULT_ALLOWED_TAGS = (
    "tech",
    "exposure",
    "disclosure",
    "config",
    "misconfig",
    "misconfiguration",
    "network",
    "dns",
    "ssl",
    "headers",
)


@dataclass
class NucleiTemplatePolicy:
    """Security policy governing permitted Nuclei templates and severities."""

    allowed_severities: list[str] = field(default_factory=lambda: list(DEFAULT_ALLOWED_SEVERITIES))
    allowed_tags: list[str] = field(default_factory=lambda: list(DEFAULT_ALLOWED_TAGS))
    excluded_tags: list[str] = field(default_factory=lambda: list(DEFAULT_EXCLUDED_TAGS))
    disable_interactsh: bool = True
    rate_limit: int = 15
    concurrency: int = 10


class NucleiAdapter(ToolAdapter):
    """
    Wraps the external ProjectDiscovery 'nuclei' vulnerability scanner binary.

    Enforces:
    - Version detection (tested with Nuclei v3.0.0 - v3.11.x+).
    - Non-shell subprocess execution with real-time JSONL stream parsing.
    - Explicit approved-template policy excluding destructive/DoS/fuzzing tags.
    - Mandatory `-no-interactsh` disabling external OAST telemetry.
    - Full finding normalization into BountyPilot Finding models with evidence redaction.
    """

    def __init__(self, custom_path: str | None = None) -> None:
        super().__init__(
            binary_name="nuclei",
            display_name="ProjectDiscovery Nuclei",
            custom_path=custom_path,
            supported_versions="v3.0.0 - v3.11.x+",
            version_flag="-version",
            version_regex=r"Nuclei\s+Engine\s+Version:\s*v?([0-9]+\.[0-9]+\.[0-9]+)|nuclei\s+version\s+v?([0-9]+\.[0-9]+\.[0-9]+)",
        )

    def run(
        self,
        target: str,
        engagement_id: str | None = None,
        policy: NucleiTemplatePolicy | None = None,
        timeout: float = 120.0,
        cancel_event: threading.Event | None = None,
        **_kwargs: Any,
    ) -> ToolExecutionResult:
        """
        Execute Nuclei vulnerability scan safely against authorized target.
        """
        status_info = self.check_availability()
        if not status_info.available or not status_info.path:
            raise ToolNotFoundError(
                f"Cannot execute nuclei: {status_info.reason}. Use native BountyPilot analyzers instead."
            )

        active_policy = policy or NucleiTemplatePolicy()
        safe_rate = int(AdapterSecurityEnforcer.clamp_rate_limit(active_policy.rate_limit))
        safe_timeout = AdapterSecurityEnforcer.clamp_timeout(timeout)

        cmd = [
            status_info.path,
            "-u",
            target,
            "-silent",
            "-jsonl",
            "-rate-limit",
            str(safe_rate),
            "-concurrency",
            str(min(active_policy.concurrency, 25)),
            "-timeout",
            "5",
        ]

        # External callbacks and update telemetry are strictly suppressed
        cmd.append("-no-interactsh")
        cmd.append("-duc")
        cmd.append("-no-stdin")

        from pathlib import Path

        templates_dir = Path("C:/BountyPilot/tools/nuclei-templates")
        if templates_dir.is_dir():
            cmd.extend(["-t", str(templates_dir)])

        if active_policy.allowed_severities:
            cmd.extend(["-severity", ",".join(active_policy.allowed_severities)])

        if active_policy.allowed_tags:
            cmd.extend(["-tags", ",".join(active_policy.allowed_tags)])

        if active_policy.excluded_tags:
            cmd.extend(["-exclude-tags", ",".join(active_policy.excluded_tags)])

        parsed_findings: list[Finding] = []
        raw_json_records: list[dict[str, Any]] = []
        seen_keys: set[tuple[str, str]] = set()

        def _handle_jsonl_line(line: str) -> None:
            if not line.startswith("{"):
                return
            with contextlib.suppress(json.JSONDecodeError):
                record = json.loads(line)
                raw_json_records.append(record)
                if engagement_id:
                    finding = ToolOutputNormalizer.normalize_nuclei_record(
                        record=record,
                        engagement_id=engagement_id,
                        tool_version=status_info.version,
                    )
                    if finding:
                        dedup_key = (
                            finding.rule_id,
                            finding.affected_urls[0] if finding.affected_urls else "",
                        )
                        if dedup_key not in seen_keys:
                            seen_keys.add(dedup_key)
                            parsed_findings.append(finding)

        result = self.execute_subprocess(
            cmd=cmd,
            target=target,
            timeout=safe_timeout,
            cancel_event=cancel_event,
            line_callback=_handle_jsonl_line,
        )

        result.raw_records = raw_json_records
        result.metadata["findings"] = parsed_findings
        result.metadata["findings_count"] = len(parsed_findings)

        # Mark partial completion if tool timed out or failed but collected some valid findings
        if result.status in (ExecutionStatus.FAILED, ExecutionStatus.TIMED_OUT) and parsed_findings:
            result.status = ExecutionStatus.PARTIALLY_COMPLETED

        return result
