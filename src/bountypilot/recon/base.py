"""Base interfaces and adapters for external security tools and reconnaissance modules."""

import shutil
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class AdapterStatus:
    """Status of an external CLI tool adapter."""

    name: str
    available: bool
    version: str | None = None
    path: str | None = None
    reason: str = ""


class ToolAdapter(ABC):
    """
    Abstract base class for pluggable CLI tool adapters.

    External adapters wrap command-line security tools (e.g., subfinder, dnsx, httpx).
    They must detect missing dependencies cleanly and never fabricate results.
    """

    def __init__(self, binary_name: str, custom_path: str | None = None) -> None:
        self.binary_name = binary_name
        self.custom_path = custom_path

    def check_availability(self) -> AdapterStatus:
        """Check whether the binary is installed and executable on the host."""
        resolved = self.custom_path or shutil.which(self.binary_name)
        if not resolved:
            return AdapterStatus(
                name=self.binary_name,
                available=False,
                reason=f"Binary '{self.binary_name}' not found on system PATH. Native engine will be used.",
            )
        return AdapterStatus(
            name=self.binary_name,
            available=True,
            path=resolved,
            reason="Tool is installed and executable.",
        )

    @property
    def is_available(self) -> bool:
        """Convenience property returning whether the tool is available."""
        return self.check_availability().available

    @abstractmethod
    def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        """Execute the tool safely and return normalized output."""
        raise NotImplementedError
