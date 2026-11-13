"""Adapter for ProjectDiscovery nuclei vulnerability scanner CLI."""

import contextlib
import json
import logging
import subprocess
from typing import Any

from bountypilot.core.exceptions import ToolNotFoundError
from bountypilot.recon.base import ToolAdapter

logger = logging.getLogger(__name__)


class NucleiAdapter(ToolAdapter):
    """
    Wraps the external ProjectDiscovery 'nuclei' CLI binary.

    If nuclei is not installed on system PATH, reports clear availability status
    and raises ToolNotFoundError on run.
    """

    def __init__(self, custom_path: str | None = None) -> None:
        super().__init__(binary_name="nuclei", custom_path=custom_path)

    def run(
        self,
        target: str,
        tags: list[str] | None = None,
        timeout: float = 60.0,
        **kwargs: Any,
    ) -> dict[str, Any]:
        """
        Execute nuclei template scan against authorized target.

        Never fabricates results if nuclei is unavailable.
        """
        status = self.check_availability()
        if not status.available or not status.path:
            raise ToolNotFoundError(
                f"Cannot execute nuclei: {status.reason}. Use native BountyPilot analyzers instead."
            )

        cmd = [
            status.path,
            "-u",
            target,
            "-silent",
            "-jsonl",
            "-no-interactsh",
            "-rate-limit",
            str(kwargs.get("rate_limit", 15)),
        ]
        if tags:
            cmd.extend(["-tags", ",".join(tags)])

        try:
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            findings: list[dict[str, Any]] = []
            for line in res.stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                with contextlib.suppress(json.JSONDecodeError):
                    findings.append(json.loads(line))

            return {
                "tool": "nuclei",
                "target": target,
                "findings": findings,
                "exit_code": res.returncode,
                "error": res.stderr.strip() if res.returncode != 0 else None,
            }
        except subprocess.TimeoutExpired as exc:
            return {
                "tool": "nuclei",
                "target": target,
                "findings": [],
                "exit_code": -1,
                "error": f"nuclei execution timed out after {timeout}s: {exc}",
            }
