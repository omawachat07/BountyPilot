"""Adapter for ProjectDiscovery Subfinder CLI."""

import json
import logging
import subprocess
from typing import Any

from bountypilot.core.exceptions import ToolNotFoundError
from bountypilot.recon.base import ToolAdapter

logger = logging.getLogger(__name__)


class SubfinderAdapter(ToolAdapter):
    """
    Wraps the external ProjectDiscovery 'subfinder' command-line binary.

    If subfinder is not installed on the system PATH, reports clear availability status
    and raises ToolNotFoundError on run, triggering transparent fallback to native Python engine.
    """

    def __init__(self, custom_path: str | None = None) -> None:
        super().__init__(binary_name="subfinder", custom_path=custom_path)

    def run(self, target: str, timeout: float = 30.0, **kwargs: Any) -> dict[str, Any]:
        """
        Execute subfinder passive subdomain discovery.

        Never fabricates results if subfinder is unavailable.
        """
        status = self.check_availability()
        if not status.available or not status.path:
            raise ToolNotFoundError(
                f"Cannot execute Subfinder: {status.reason}. Use native Python engine instead."
            )

        cmd = [
            status.path,
            "-d",
            target,
            "-silent",
            "-json",
            "-rate-limit",
            str(kwargs.get("rate_limit", 10)),
        ]

        try:
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            discovered_hosts: list[str] = []
            for line in res.stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                    host = data.get("host")
                    if host:
                        discovered_hosts.append(host)
                except json.JSONDecodeError:
                    discovered_hosts.append(line)

            return {
                "tool": "subfinder",
                "target": target,
                "discovered_hosts": discovered_hosts,
                "exit_code": res.returncode,
                "error": res.stderr.strip() if res.returncode != 0 else None,
            }
        except subprocess.TimeoutExpired as exc:
            return {
                "tool": "subfinder",
                "target": target,
                "discovered_hosts": [],
                "exit_code": -1,
                "error": f"Subfinder execution timed out after {timeout}s: {exc}",
            }
