"""Central Registry and Lifecycle Manager for External Security Tool Adapters (Phase 4A)."""

from collections.abc import Callable

from bountypilot.recon.adapters.dnsx import DnsxAdapter
from bountypilot.recon.adapters.httpx_cli import HttpxCliAdapter
from bountypilot.recon.adapters.katana import KatanaAdapter
from bountypilot.recon.adapters.naabu import NaabuAdapter
from bountypilot.recon.adapters.nmap import NmapAdapter
from bountypilot.recon.adapters.nuclei import NucleiAdapter
from bountypilot.recon.adapters.subfinder import SubfinderAdapter
from bountypilot.recon.adapters.zap import ZapAdapter
from bountypilot.recon.base import AdapterStatus, ToolAdapter


class ToolRegistry:
    """
    Registry providing discovery, availability inspection, and instantiation
    for all external CLI security tool adapters.
    """

    _ADAPTER_FACTORIES: dict[str, Callable[[], ToolAdapter]] = {
        "subfinder": SubfinderAdapter,
        "dnsx": DnsxAdapter,
        "httpx": HttpxCliAdapter,
        "katana": KatanaAdapter,
        "nuclei": NucleiAdapter,
        "naabu": NaabuAdapter,
        "nmap": NmapAdapter,
        "zap": ZapAdapter,
    }

    @classmethod
    def get_all_adapters(cls) -> list[ToolAdapter]:
        """Return instances of all registered adapters."""
        return [factory() for factory in cls._ADAPTER_FACTORIES.values()]

    @classmethod
    def get_adapter(cls, name: str) -> ToolAdapter | None:
        """Lookup and instantiate adapter by binary name."""
        factory = cls._ADAPTER_FACTORIES.get(name.lower())
        if factory:
            return factory()
        return None

    @classmethod
    def get_statuses(cls) -> list[AdapterStatus]:
        """Check availability and version across all registered adapters."""
        return [adapter.check_availability() for adapter in cls.get_all_adapters()]
