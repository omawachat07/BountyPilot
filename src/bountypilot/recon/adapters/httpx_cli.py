"""Adapter for ProjectDiscovery httpx CLI binary."""

import contextlib
import json
import logging
import subprocess
from typing import Any

from bountypilot.core.exceptions import ToolNotFoundError
from bountypilot.recon.base import ToolAdapter

logger = logging.getLogger(__name__)


class HttpxCliAdapter(ToolAdapter):
    """
    Wraps the external ProjectDiscovery 'httpx' command-line binary.

    Distinguished from the Python httpx HTTP client library.
    If httpx binary is not installed, reports clear status and raises ToolNotFoundError on run.
    """

    def __init__(self, custom_path: str | None = None) -> None:
        super().__init__(binary_name="httpx", custom_path=custom_path)

    def run(self, target: str, timeout: float = 20.0, **_kwargs: Any) -> dict[str, Any]:
        """
        Execute httpx CLI probing.

        Never fabricates results if binary is unavailable.
        """
        status = self.check_availability()
        if not status.available or not status.path:
            raise ToolNotFoundError(
                f"Cannot execute httpx CLI: {status.reason}. Use native GuardedHttpClient instead."
            )

        cmd = [
            status.path,
            "-u",
            target,
            "-silent",
            "-json",
            "-title",
            "-tech-detect",
            "-status-code",
            "-web-server",
        ]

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
                "tool": "httpx_cli",
                "target": target,
                "findings": findings,
                "exit_code": res.returncode,
                "error": res.stderr.strip() if res.returncode != 0 else None,
            }
        except subprocess.TimeoutExpired as exc:
            return {
                "tool": "httpx_cli",
                "target": target,
                "findings": [],
                "exit_code": -1,
                "error": f"httpx CLI execution timed out after {timeout}s: {exc}",
            }
