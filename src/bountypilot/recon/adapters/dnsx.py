"""Adapter for ProjectDiscovery dnsx CLI."""

import contextlib
import json
import logging
import subprocess
from typing import Any

from bountypilot.core.exceptions import ToolNotFoundError
from bountypilot.recon.base import ToolAdapter

logger = logging.getLogger(__name__)


class DnsxAdapter(ToolAdapter):
    """
    Wraps the external ProjectDiscovery 'dnsx' command-line binary.

    If dnsx is not installed on the system PATH, reports clear availability status
    and raises ToolNotFoundError on run.
    """

    def __init__(self, custom_path: str | None = None) -> None:
        super().__init__(binary_name="dnsx", custom_path=custom_path)

    def run(self, target: str, timeout: float = 20.0, **_kwargs: Any) -> dict[str, Any]:
        """
        Execute dnsx resolution.

        Never fabricates results if dnsx is unavailable.
        """
        status = self.check_availability()
        if not status.available or not status.path:
            raise ToolNotFoundError(
                f"Cannot execute dnsx: {status.reason}. Use native dnspython engine instead."
            )

        cmd = [
            status.path,
            "-d",
            target,
            "-silent",
            "-json",
            "-a",
            "-aaaa",
            "-cname",
            "-mx",
            "-ns",
            "-txt",
            "-soa",
        ]

        try:
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            records: list[dict[str, Any]] = []
            for line in res.stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                with contextlib.suppress(json.JSONDecodeError):
                    records.append(json.loads(line))

            return {
                "tool": "dnsx",
                "target": target,
                "records": records,
                "exit_code": res.returncode,
                "error": res.stderr.strip() if res.returncode != 0 else None,
            }
        except subprocess.TimeoutExpired as exc:
            return {
                "tool": "dnsx",
                "target": target,
                "records": [],
                "exit_code": -1,
                "error": f"dnsx execution timed out after {timeout}s: {exc}",
            }
