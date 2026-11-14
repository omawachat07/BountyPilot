"""Central security assessment orchestrator and per-check execution boundary."""

import time
import uuid
from datetime import UTC, datetime

from pydantic import BaseModel, Field

from bountypilot.analyzers.ai_appsec import AIAppSecAnalyzer
from bountypilot.analyzers.api_security import ApiSecurityAnalyzer
from bountypilot.analyzers.auth_config import AuthConfigAnalyzer
from bountypilot.analyzers.authenticated import AccessControlAnalyzer
from bountypilot.analyzers.base import BaseAnalyzer, RawFinding
from bountypilot.analyzers.business_logic import BusinessLogicAnalyzer
from bountypilot.analyzers.cache import CacheBehaviorAnalyzer
from bountypilot.analyzers.cookies import CookieSecurityAnalyzer
from bountypilot.analyzers.cors import CorsPolicyAnalyzer
from bountypilot.analyzers.directory_listing import DirectoryListingAnalyzer
from bountypilot.analyzers.disclosure import InformationDisclosureAnalyzer
from bountypilot.analyzers.forms import HtmlFormAnalyzer
from bountypilot.analyzers.headers import SecurityHeadersAnalyzer
from bountypilot.analyzers.injection import InjectionAnalyzer
from bountypilot.analyzers.input_testing import InputTestingAnalyzer
from bountypilot.analyzers.methods import HttpMethodsAnalyzer
from bountypilot.analyzers.mixed_content import MixedContentAnalyzer
from bountypilot.analyzers.sensitive_files import SensitiveFilesAnalyzer
from bountypilot.analyzers.tls import TlsHttpsAnalyzer
from bountypilot.analyzers.upgrade import HttpUpgradeAnalyzer
from bountypilot.core.enums import CheckStatus, Confidence
from bountypilot.crawler.models import EndpointRecord
from bountypilot.network.client import GuardedHttpClient
from bountypilot.network.response import GuardedResponse


def utc_now() -> datetime:
    """Return current UTC timestamp."""
    return datetime.now(UTC)


class CheckExecution(BaseModel):
    """Execution telemetry for an individual check run against an endpoint."""

    check_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    analyzer_id: str
    analyzer_name: str
    endpoint_url: str
    status: CheckStatus
    duration_ms: float = 0.0
    findings_count: int = 0
    error_message: str | None = None


class AssessmentResult(BaseModel):
    """Aggregate results from an analysis run."""

    assessment_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    engagement_id: str
    started_at: datetime = Field(default_factory=utc_now)
    completed_at: datetime = Field(default_factory=utc_now)
    total_endpoints: int = 0
    total_checks_executed: int = 0
    checks: list[CheckExecution] = Field(default_factory=list)
    raw_findings: list[RawFinding] = Field(default_factory=list)


class AnalysisOrchestrator:
    """Registers and executes passive and safe active analyzers with strict failure isolation."""

    def __init__(self, analyzers: list[BaseAnalyzer] | None = None) -> None:
        self._analyzers: list[BaseAnalyzer] = analyzers or []

    def register(self, analyzer: BaseAnalyzer) -> None:
        """Register an analyzer."""
        self._analyzers.append(analyzer)

    @classmethod
    def create_default(
        cls,
        client: GuardedHttpClient | None = None,
        sentinel_origin: str = "https://bountypilot.sentinel.local",
    ) -> "AnalysisOrchestrator":
        """Instantiate orchestrator with all approved passive and safe active analyzers."""
        analyzers: list[BaseAnalyzer] = [
            # Passive checks
            SecurityHeadersAnalyzer(),
            CookieSecurityAnalyzer(),
            TlsHttpsAnalyzer(),
            MixedContentAnalyzer(),
            CacheBehaviorAnalyzer(),
            HtmlFormAnalyzer(),
            InformationDisclosureAnalyzer(),
            DirectoryListingAnalyzer(),
            AuthConfigAnalyzer(),
            InputTestingAnalyzer(),
            InjectionAnalyzer(),
            ApiSecurityAnalyzer(),
            AccessControlAnalyzer(),
            BusinessLogicAnalyzer(),
            AIAppSecAnalyzer(),
            # Safe active checks
            CorsPolicyAnalyzer(client=client, sentinel_origin=sentinel_origin),
            HttpMethodsAnalyzer(client=client),
            HttpUpgradeAnalyzer(client=client),
            SensitiveFilesAnalyzer(client=client),
        ]
        return cls(analyzers=analyzers)

    def run_assessment(
        self,
        engagement_id: str,
        endpoints: list[EndpointRecord],
        responses: dict[str, GuardedResponse],
    ) -> AssessmentResult:
        """
        Execute registered analyzers across all discovered endpoints.

        Ensures:
        - Per-check isolation (errors in one analyzer do not abort the assessment)
        - Accurate tracking of passed, failed, incomplete, and manual-review checks
        """
        started_at = utc_now()
        checks: list[CheckExecution] = []
        all_raw_findings: list[RawFinding] = []

        for endpoint in endpoints:
            url = endpoint.url
            resp = responses.get(url)

            # If response is missing from crawl map, create lightweight representation
            if not resp:
                resp = GuardedResponse(
                    url=url,
                    status_code=endpoint.status_code,
                    method=endpoint.method,
                    headers=endpoint.headers,
                    text="",
                    content_type=endpoint.content_type,
                    byte_size=endpoint.byte_size,
                    response_time_ms=endpoint.response_time_ms,
                )

            for analyzer in self._analyzers:
                t0 = time.monotonic()
                try:
                    findings = analyzer.analyze(resp, endpoint)
                    duration_ms = (time.monotonic() - t0) * 1000.0

                    if not findings:
                        status = CheckStatus.PASSED
                    elif any(f.confidence == Confidence.MANUAL_VERIFICATION for f in findings):
                        status = CheckStatus.MANUAL_REVIEW
                    else:
                        status = CheckStatus.FAILED

                    checks.append(
                        CheckExecution(
                            analyzer_id=analyzer.analyzer_id,
                            analyzer_name=analyzer.name,
                            endpoint_url=url,
                            status=status,
                            duration_ms=duration_ms,
                            findings_count=len(findings),
                        )
                    )
                    all_raw_findings.extend(findings)

                except Exception as exc:
                    duration_ms = (time.monotonic() - t0) * 1000.0
                    checks.append(
                        CheckExecution(
                            analyzer_id=analyzer.analyzer_id,
                            analyzer_name=analyzer.name,
                            endpoint_url=url,
                            status=CheckStatus.INCOMPLETE,
                            duration_ms=duration_ms,
                            findings_count=0,
                            error_message=f"Analyzer error: {exc}",
                        )
                    )

        completed_at = utc_now()
        return AssessmentResult(
            engagement_id=engagement_id,
            started_at=started_at,
            completed_at=completed_at,
            total_endpoints=len(endpoints),
            total_checks_executed=len(checks),
            checks=checks,
            raw_findings=all_raw_findings,
        )
