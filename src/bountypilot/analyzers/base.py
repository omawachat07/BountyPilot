"""Base analyzer interface and finding transfer models."""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from bountypilot.core.enums import Confidence, Severity
from bountypilot.crawler.models import EndpointRecord
from bountypilot.network.response import GuardedResponse


@dataclass
class RawFinding:
    """An individual security observation or weakness identified by an analyzer."""

    rule_id: str
    title: str
    description: str
    category: str
    severity: Severity
    confidence: Confidence
    affected_url: str
    evidence: str
    detection_method: str
    reproduction_steps: str
    impact: str
    remediation: str
    cwe_id: str | None = None
    heuristic_score: float = 0.0
    owasp_category: str | None = None
    wstg_id: str | None = None
    manual_review_notes: str | None = None
    extra_details: dict[str, object] = field(default_factory=dict)
    response_status: int | None = None
    method: str = "GET"
    headers: dict[str, str] = field(default_factory=dict)
    headers_snippet: str | None = None
    cookie_name: str | None = None
    cookie_category: str | None = None


class BaseAnalyzer(ABC):
    """Abstract base class for all passive and safe active security analyzers."""

    @property
    @abstractmethod
    def analyzer_id(self) -> str:
        """Unique identifier for the analyzer."""
        ...

    @property
    @abstractmethod
    def name(self) -> str:
        """Human-readable analyzer name."""
        ...

    @abstractmethod
    def analyze(
        self,
        response: GuardedResponse,
        endpoint: EndpointRecord | None = None,
    ) -> list[RawFinding]:
        """Inspect response metadata and body, returning zero or more findings."""
        ...
