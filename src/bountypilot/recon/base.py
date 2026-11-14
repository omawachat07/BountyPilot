"""Base interfaces and adapters for external security tools and reconnaissance modules."""

import contextlib
import logging
import re
import shutil
import subprocess
import threading
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from bountypilot.core.exceptions import ToolNotFoundError

logger = logging.getLogger(__name__)


class ExecutionStatus(StrEnum):
    """Execution lifecycle status of an external tool run."""

    UNAVAILABLE = "UNAVAILABLE"
    NOT_STARTED = "NOT_STARTED"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    PARTIALLY_COMPLETED = "PARTIALLY_COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    TIMED_OUT = "TIMED_OUT"


@dataclass(frozen=True)
class AdapterStatus:
    """Availability and compatibility status of an external CLI tool adapter."""

    name: str
    display_name: str
    available: bool
    version: str | None = None
    path: str | None = None
    supported_versions: str = ""
    is_optional: bool = True
    reason: str = ""


@dataclass
class ToolExecutionResult:
    """Detailed result and execution telemetry from an external tool run."""

    tool_name: str
    tool_version: str | None
    status: ExecutionStatus
    target: str
    exit_code: int | None = None
    duration_seconds: float = 0.0
    command_args: list[str] = field(default_factory=list)
    raw_records: list[dict[str, Any]] = field(default_factory=list)
    stdout: str = ""
    stderr: str = ""
    error_message: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def is_success(self) -> bool:
        """True if tool completed without fatal errors and has zero exit code."""
        return self.status == ExecutionStatus.COMPLETED and self.exit_code == 0

    def __getitem__(self, key: str) -> Any:
        """Backward-compatible dictionary access for existing test suites."""
        if key in ("tool", "tool_name"):
            return self.tool_name
        if key == "alerts":
            return self.metadata.get("alerts", [])
        if key == "discovered_hosts":
            return [r.get("host") for r in self.raw_records if "host" in r]
        if key == "open_ports":
            ports = self.metadata.get("ports", [])
            return [p.port if hasattr(p, "port") else p for p in ports]
        if key == "findings":
            return self.metadata.get("findings", [])
        if hasattr(self, key):
            return getattr(self, key)
        if key in self.metadata:
            return self.metadata[key]
        raise KeyError(key)

    def __contains__(self, key: object) -> bool:
        """Support 'in' checks."""
        if not isinstance(key, str):
            return False
        return (
            key in ("tool", "tool_name", "alerts", "discovered_hosts", "open_ports", "findings")
            or hasattr(self, key)
            or key in self.metadata
        )


class ToolAdapter(ABC):
    """
    Abstract base class for production-quality CLI tool adapters.

    Guarantees:
    - Real executable discovery and version detection without shell interpolation.
    - Subprocess timeouts, resource bounds, and safe cancellation via SIGTERM/SIGKILL.
    - Streaming stdout/stderr line consumption and JSON/JSONL extraction.
    - Structured error reporting and persistent execution telemetry.
    - Clean fallback when tools are missing without simulating or fabricating output.
    """

    def __init__(
        self,
        binary_name: str,
        display_name: str | None = None,
        custom_path: str | None = None,
        supported_versions: str = "v1.0.0+",
        version_flag: str = "-version",
        version_regex: str = r"v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)",
    ) -> None:
        self.binary_name = binary_name
        self.display_name = display_name or binary_name.capitalize()
        self.custom_path = custom_path
        self.supported_versions = supported_versions
        self.version_flag = version_flag
        self.version_regex = version_regex
        self._cached_version: str | None = None

    def get_executable_path(self) -> str | None:
        """Resolve executable path on host without executing."""
        if self.custom_path and shutil.which(self.custom_path):
            return self.custom_path

        # Managed toolchain path check in C:/BountyPilot/tools
        from pathlib import Path

        tools_dir = Path("C:/BountyPilot/tools")
        candidates = [
            tools_dir / self.binary_name / f"{self.binary_name}.exe",
            tools_dir / f"{self.binary_name}.exe",
            tools_dir / self.binary_name / self.binary_name,
            Path("C:/Program Files (x86)")
            / self.binary_name.capitalize()
            / f"{self.binary_name}.exe",
            Path("C:/Program Files (x86)") / self.binary_name / f"{self.binary_name}.exe",
            Path("C:/Program Files") / self.binary_name.capitalize() / f"{self.binary_name}.exe",
            Path("C:/Program Files") / self.binary_name / f"{self.binary_name}.exe",
        ]
        for cand in candidates:
            if cand.is_file():
                return str(cand)

        return shutil.which(self.binary_name)

    def detect_version(self, path: str) -> str | None:
        """
        Extract real installed version from executable without shell invocation.
        Times out safely in 3 seconds.
        """
        if self._cached_version:
            return self._cached_version

        try:
            res = subprocess.run(
                [path, self.version_flag],
                capture_output=True,
                text=True,
                timeout=3.0,
                check=False,
            )
            output = f"{res.stdout}\n{res.stderr}"
            match = re.search(self.version_regex, output, re.IGNORECASE)
            if match:
                for grp in match.groups():
                    if grp:
                        self._cached_version = grp
                        return self._cached_version
                self._cached_version = match.group(0)
                return self._cached_version
        except Exception as exc:
            logger.debug("Failed to detect version for %s: %s", path, exc)

        return None

    def check_availability(self) -> AdapterStatus:
        """Check whether the binary is installed, executable, and detect version."""
        resolved = self.get_executable_path()
        if not resolved:
            return AdapterStatus(
                name=self.binary_name,
                display_name=self.display_name,
                available=False,
                supported_versions=self.supported_versions,
                reason=f"Binary '{self.binary_name}' not found on system PATH. Native Python engine will be used.",
            )

        version = self.detect_version(resolved)
        return AdapterStatus(
            name=self.binary_name,
            display_name=self.display_name,
            available=True,
            version=version,
            path=resolved,
            supported_versions=self.supported_versions,
            reason=f"{self.display_name} is available (version {version or 'detected'}).",
        )

    @property
    def is_available(self) -> bool:
        """Convenience property returning whether the tool is available."""
        return self.check_availability().available

    def execute_subprocess(
        self,
        cmd: list[str],
        target: str,
        timeout: float = 60.0,
        cancel_event: threading.Event | None = None,
        line_callback: Callable[[str], None] | None = None,
    ) -> ToolExecutionResult:
        """
        Execute command securely via subprocess.Popen without shell interpolation.

        Handles:
        - Real-time line-by-line reading of stdout and stderr.
        - Graceful cancellation and kill termination on cancellation or timeout.
        - Execution timing and structured error logging.
        """
        status_info = self.check_availability()
        if not status_info.available or not status_info.path:
            raise ToolNotFoundError(
                f"Cannot execute {self.display_name}: {status_info.reason}. Use native engine instead."
            )

        start_time = time.monotonic()
        stdout_lines: list[str] = []
        stderr_lines: list[str] = []

        # Sanitize command args for logging (mask passwords/tokens)
        sanitized_args = [
            arg
            if not re.search(r"(?:key|token|secret|password|auth)=", arg, re.IGNORECASE)
            else "[REDACTED]"
            for arg in cmd
        ]

        logger.info("Executing external tool: %s", " ".join(sanitized_args))

        proc: subprocess.Popen[str] | None = None
        try:
            # Explicitly NO shell=True; list of arguments prevents shell injection
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )

            def _read_stream(
                stream: Any,
                sink: list[str],
                cb: Callable[[str], None] | None = None,
            ) -> None:
                if stream is None:
                    return
                for raw_line in iter(stream.readline, ""):
                    line = raw_line.strip()
                    if line:
                        sink.append(line)
                        if cb:
                            with contextlib.suppress(Exception):
                                cb(line)
                stream.close()

            stdout_thread = threading.Thread(
                target=_read_stream,
                args=(proc.stdout, stdout_lines, line_callback),
                daemon=True,
            )
            stderr_thread = threading.Thread(
                target=_read_stream,
                args=(proc.stderr, stderr_lines, None),
                daemon=True,
            )

            stdout_thread.start()
            stderr_thread.start()

            # Bounded monitoring loop supporting cancellation and timeout
            while proc.poll() is None:
                elapsed = time.monotonic() - start_time
                if cancel_event and cancel_event.is_set():
                    self._terminate_process(proc)
                    return ToolExecutionResult(
                        tool_name=self.binary_name,
                        tool_version=status_info.version,
                        status=ExecutionStatus.CANCELLED,
                        target=target,
                        exit_code=-1,
                        duration_seconds=elapsed,
                        command_args=sanitized_args,
                        stdout="\n".join(stdout_lines),
                        stderr="\n".join(stderr_lines),
                        error_message="Execution cancelled by analyst.",
                    )

                if elapsed > timeout:
                    self._terminate_process(proc)
                    return ToolExecutionResult(
                        tool_name=self.binary_name,
                        tool_version=status_info.version,
                        status=ExecutionStatus.TIMED_OUT,
                        target=target,
                        exit_code=-1,
                        duration_seconds=elapsed,
                        command_args=sanitized_args,
                        stdout="\n".join(stdout_lines),
                        stderr="\n".join(stderr_lines),
                        error_message=f"Process exceeded timeout limit ({timeout:.1f}s).",
                    )

                time.sleep(0.05)

            stdout_thread.join(timeout=1.0)
            stderr_thread.join(timeout=1.0)

            duration = time.monotonic() - start_time
            exit_code = proc.returncode

            status = ExecutionStatus.COMPLETED if exit_code == 0 else ExecutionStatus.FAILED
            err_msg = "\n".join(stderr_lines).strip() if exit_code != 0 else None

            return ToolExecutionResult(
                tool_name=self.binary_name,
                tool_version=status_info.version,
                status=status,
                target=target,
                exit_code=exit_code,
                duration_seconds=duration,
                command_args=sanitized_args,
                stdout="\n".join(stdout_lines),
                stderr="\n".join(stderr_lines),
                error_message=err_msg,
            )

        except Exception as exc:
            duration = time.monotonic() - start_time
            if proc and proc.poll() is None:
                self._terminate_process(proc)
            return ToolExecutionResult(
                tool_name=self.binary_name,
                tool_version=status_info.version,
                status=ExecutionStatus.FAILED,
                target=target,
                exit_code=-1,
                duration_seconds=duration,
                command_args=sanitized_args,
                stdout="\n".join(stdout_lines),
                stderr="\n".join(stderr_lines),
                error_message=f"Subprocess execution exception: {exc}",
            )

    def _terminate_process(self, proc: subprocess.Popen[str]) -> None:
        """Politely terminate process, escalating to kill if unresponsive."""
        try:
            proc.terminate()
            try:
                proc.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=1.0)
        except Exception as exc:
            logger.debug("Process termination cleanup: %s", exc)

    @abstractmethod
    def run(self, target: str, **kwargs: Any) -> ToolExecutionResult:
        """Execute the tool safely and return structured ToolExecutionResult."""
        raise NotImplementedError
