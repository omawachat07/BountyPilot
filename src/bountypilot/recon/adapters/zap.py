"""Adapter for OWASP ZAP (Zed Attack Proxy) integration (Phase 3 & 4A)."""

import contextlib
import json
import logging
import shutil
import subprocess
import time
from typing import Any

import httpx

from bountypilot.core.exceptions import ToolNotFoundError
from bountypilot.recon.base import AdapterStatus, ExecutionStatus, ToolAdapter, ToolExecutionResult

logger = logging.getLogger(__name__)


class ZapAdapter(ToolAdapter):
    """
    Adapter for OWASP ZAP (Zed Attack Proxy).

    License: Apache License 2.0.
    Integration model: Supports either the ZAP command-line runner (`zap.bat` / `zap.sh` / `zap-baseline.py`)
    or a running local ZAP API daemon (`http://127.0.0.1:8080`).

    If ZAP is not installed or the daemon is not running, reports clear availability status
    and raises ToolNotFoundError on run, falling back cleanly to BountyPilot's native Python engine.
    Never fabricates scan results.
    """

    def __init__(
        self,
        custom_path: str | None = None,
        api_url: str = "http://127.0.0.1:8080",
        api_key: str = "",
    ) -> None:
        super().__init__(
            binary_name="zap",
            display_name="OWASP ZAP",
            custom_path=custom_path,
            supported_versions="v2.12.0+",
            version_flag="-version",
        )
        self.api_url = api_url.rstrip("/")
        self.api_key = api_key

    def check_availability(self) -> AdapterStatus:
        """
        Check whether ZAP CLI binary exists or ZAP API daemon is active on loopback.
        """
        # 1. Check if ZAP daemon is responding over HTTP API
        try:
            with httpx.Client(timeout=2.0) as client:
                resp = client.get(f"{self.api_url}/JSON/core/view/version/")
                if resp.status_code == 200:
                    data = resp.json()
                    version = data.get("version", "unknown")
                    return AdapterStatus(
                        name="zap_api",
                        display_name="OWASP ZAP API Daemon",
                        available=True,
                        version=version,
                        path=self.api_url,
                        supported_versions=self.supported_versions,
                        reason=f"OWASP ZAP API daemon is active (version {version}).",
                    )
        except Exception:
            pass

        # 2. Check system PATH for ZAP executable or python baseline script
        for candidate in ("zap.bat", "zap.sh", "zap", "zap-baseline.py"):
            resolved = self.custom_path or shutil.which(candidate)
            if resolved:
                return AdapterStatus(
                    name="zap_cli",
                    display_name="OWASP ZAP CLI",
                    available=True,
                    path=resolved,
                    supported_versions=self.supported_versions,
                    reason=f"OWASP ZAP CLI binary found at {resolved}.",
                )

        return AdapterStatus(
            name="zap",
            display_name="OWASP ZAP",
            available=False,
            supported_versions=self.supported_versions,
            reason="OWASP ZAP binary or API daemon not found on host. Native Python assessment engine will be used.",
        )

    def run(
        self,
        target: str,
        timeout: float = 60.0,
        **_kwargs: Any,
    ) -> ToolExecutionResult:
        """
        Execute safe ZAP passive/baseline scan against authorized target.

        Never fabricates results if ZAP is unavailable.
        """
        status_info = self.check_availability()
        if not status_info.available:
            raise ToolNotFoundError(
                f"Cannot execute OWASP ZAP: {status_info.reason}. Use native BountyPilot analyzers instead."
            )

        start_time = time.monotonic()

        # If API daemon is active, query alerts for the target
        if status_info.name == "zap_api":
            headers = {"X-ZAP-API-Key": self.api_key} if self.api_key else {}
            try:
                with httpx.Client(timeout=timeout) as client:
                    resp = client.get(
                        f"{self.api_url}/JSON/alert/view/alertsByRisk/",
                        params={"url": target},
                        headers=headers,
                    )
                    duration = time.monotonic() - start_time
                    if resp.status_code == 200:
                        alerts = resp.json().get("alertsByRisk", [])
                        return ToolExecutionResult(
                            tool_name="zap_api",
                            tool_version=status_info.version,
                            status=ExecutionStatus.COMPLETED,
                            target=target,
                            exit_code=0,
                            duration_seconds=duration,
                            raw_records=alerts,
                            metadata={"alerts": alerts, "alerts_count": len(alerts)},
                        )
            except Exception as exc:
                duration = time.monotonic() - start_time
                return ToolExecutionResult(
                    tool_name="zap_api",
                    tool_version=status_info.version,
                    status=ExecutionStatus.FAILED,
                    target=target,
                    exit_code=-1,
                    duration_seconds=duration,
                    error_message=f"Error querying ZAP API: {exc}",
                )

        # If CLI binary is available, run baseline
        resolved_bin = status_info.path or "zap"
        cmd = [
            resolved_bin,
            "-t",
            target,
            "-J",
            "-",  # JSON report to stdout
        ]
        try:
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            duration = time.monotonic() - start_time
            alerts = []
            with contextlib.suppress(json.JSONDecodeError):
                alerts = json.loads(res.stdout).get("site", [])

            exec_status = (
                ExecutionStatus.COMPLETED if res.returncode == 0 else ExecutionStatus.FAILED
            )
            return ToolExecutionResult(
                tool_name="zap_cli",
                tool_version=status_info.version,
                status=exec_status,
                target=target,
                exit_code=res.returncode,
                duration_seconds=duration,
                command_args=cmd,
                stdout=res.stdout,
                stderr=res.stderr,
                raw_records=alerts,
                error_message=res.stderr.strip() if res.returncode != 0 else None,
                metadata={"alerts": alerts, "alerts_count": len(alerts)},
            )
        except subprocess.TimeoutExpired as exc:
            duration = time.monotonic() - start_time
            return ToolExecutionResult(
                tool_name="zap_cli",
                tool_version=status_info.version,
                status=ExecutionStatus.TIMED_OUT,
                target=target,
                exit_code=-1,
                duration_seconds=duration,
                command_args=cmd,
                error_message=f"ZAP CLI execution timed out after {timeout}s: {exc}",
            )
