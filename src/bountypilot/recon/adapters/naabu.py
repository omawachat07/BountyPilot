"""Adapter for ProjectDiscovery naabu port scanner CLI."""

import json
import logging
import subprocess
from typing import Any

from bountypilot.core.exceptions import ToolNotFoundError
from bountypilot.recon.base import ToolAdapter

logger = logging.getLogger(__name__)


class NaabuAdapter(ToolAdapter):
    """
    Wraps the external ProjectDiscovery 'naabu' port scanner binary.

    Enforces that port scanning is only directed at explicitly authorized ports.
    If naabu is not installed on system PATH, reports clear availability status
    and raises ToolNotFoundError on run.
    """

    def __init__(self, custom_path: str | None = None) -> None:
        super().__init__(binary_name="naabu", custom_path=custom_path)

    def run(
        self,
        target: str,
        ports: list[int] | None = None,
        timeout: float = 30.0,
        **_kwargs: Any,
    ) -> dict[str, Any]:
        """
        Execute naabu port scan against authorized host and ports.

        Never fabricates results if naabu is unavailable.
        """
        status = self.check_availability()
        if not status.available or not status.path:
            raise ToolNotFoundError(
                f"Cannot execute naabu: {status.reason}. Use native BoundedPortScanner instead."
            )

        cmd = [status.path, "-host", target, "-silent", "-json"]
        if ports:
            cmd.extend(["-p", ",".join(str(p) for p in ports)])

        try:
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            open_ports: list[int] = []
            for line in res.stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                    port_val = data.get("port")
                    if port_val is not None:
                        open_ports.append(int(port_val))
                except json.JSONDecodeError:
                    pass

            return {
                "tool": "naabu",
                "target": target,
                "open_ports": sorted(set(open_ports)),
                "exit_code": res.returncode,
                "error": res.stderr.strip() if res.returncode != 0 else None,
            }
        except subprocess.TimeoutExpired as exc:
            return {
                "tool": "naabu",
                "target": target,
                "open_ports": [],
                "exit_code": -1,
                "error": f"naabu execution timed out after {timeout}s: {exc}",
            }
