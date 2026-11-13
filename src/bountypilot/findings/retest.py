"""Fix-and-Retest engine for validating remediation of individual findings."""

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import httpx

from bountypilot.analyzers.auth_config import AuthConfigAnalyzer
from bountypilot.analyzers.base import BaseAnalyzer
from bountypilot.analyzers.cache import CacheBehaviorAnalyzer
from bountypilot.analyzers.cookies import CookieSecurityAnalyzer
from bountypilot.analyzers.cors import CorsPolicyAnalyzer
from bountypilot.analyzers.directory_listing import DirectoryListingAnalyzer
from bountypilot.analyzers.disclosure import InformationDisclosureAnalyzer
from bountypilot.analyzers.forms import HtmlFormAnalyzer
from bountypilot.analyzers.headers import SecurityHeadersAnalyzer
from bountypilot.analyzers.methods import HttpMethodsAnalyzer
from bountypilot.analyzers.mixed_content import MixedContentAnalyzer
from bountypilot.analyzers.sensitive_files import SensitiveFilesAnalyzer
from bountypilot.analyzers.tls import TlsHttpsAnalyzer
from bountypilot.analyzers.upgrade import HttpUpgradeAnalyzer
from bountypilot.core.enums import FindingStatus
from bountypilot.crawler.models import EndpointRecord
from bountypilot.engagements.models import Engagement
from bountypilot.findings.models import Finding
from bountypilot.network.client import GuardedHttpClient
from bountypilot.scope.guard import ScopeGuard
from bountypilot.scope.resolver import DNSResolver
from bountypilot.storage.repository import Repository

RULE_ANALYZER_MAP: dict[str, type[BaseAnalyzer]] = {
    # Headers
    "SEC_HDR_NO_CSP": SecurityHeadersAnalyzer,
    "SEC_HDR_NO_HSTS": SecurityHeadersAnalyzer,
    "SEC_HDR_NO_XFO": SecurityHeadersAnalyzer,
    "SEC_HDR_NO_CLICKJACKING_DEFENSE": SecurityHeadersAnalyzer,
    "SEC_HDR_NO_XCTO": SecurityHeadersAnalyzer,
    "SEC_HDR_NO_REFERRER": SecurityHeadersAnalyzer,
    "SEC_HDR_NO_REFERRER_POLICY": SecurityHeadersAnalyzer,
    "SEC_HDR_NO_PERMISSIONS": SecurityHeadersAnalyzer,
    "HEADER_MISSING_CSP": SecurityHeadersAnalyzer,
    "HEADER_MISSING_HSTS": SecurityHeadersAnalyzer,
    "HEADER_MISSING_XFO": SecurityHeadersAnalyzer,
    "HEADER_MISSING_XCTO": SecurityHeadersAnalyzer,
    "HEADER_MISSING_RP": SecurityHeadersAnalyzer,
    "HEADER_MISSING_PP": SecurityHeadersAnalyzer,
    # Cookies
    "COOKIE_MISSING_SECURE": CookieSecurityAnalyzer,
    "COOKIE_MISSING_HTTPONLY": CookieSecurityAnalyzer,
    "COOKIE_MISSING_SAMESITE": CookieSecurityAnalyzer,
    "COOKIE_INSECURE_SAMESITE": CookieSecurityAnalyzer,
    # TLS & Transport
    "TLS_CLEARTEXT_HTTP": TlsHttpsAnalyzer,
    "TLS_CLEARTEXT": TlsHttpsAnalyzer,
    "TRANS_CLEARTEXT_HTTP": TlsHttpsAnalyzer,
    # Mixed content
    "MIXED_CONTENT_ACTIVE": MixedContentAnalyzer,
    "MIXED_CONTENT_PASSIVE": MixedContentAnalyzer,
    "MIXED_CONTENT_DETECTED": MixedContentAnalyzer,
    # CORS
    "CORS_ARBITRARY_ORIGIN": CorsPolicyAnalyzer,
    "CORS_NULL_ORIGIN": CorsPolicyAnalyzer,
    "CORS_NULL_ORIGIN_ALLOWED": CorsPolicyAnalyzer,
    "CORS_ORIGIN_REFLECTION_ANONYMOUS": CorsPolicyAnalyzer,
    "CORS_ORIGIN_REFLECTION_WITH_CREDENTIALS": CorsPolicyAnalyzer,
    "CORS_WILDCARD_CREDENTIALS": CorsPolicyAnalyzer,
    "CORS_WILDCARD_WITH_CREDENTIALS": CorsPolicyAnalyzer,
    # Directory listing
    "DIR_LISTING_ENABLED": DirectoryListingAnalyzer,
    "DIRECTORY_LISTING": DirectoryListingAnalyzer,
    "DIRECTORY_LISTING_EXPOSED": DirectoryListingAnalyzer,
    # Information disclosure
    "INFO_SERVER_HEADER": InformationDisclosureAnalyzer,
    "INFO_BANNER_DISCLOSURE": InformationDisclosureAnalyzer,
    "INFO_VERSION_DISCLOSURE": InformationDisclosureAnalyzer,
    "DISCLOSURE_SERVER_BANNER": InformationDisclosureAnalyzer,
    "DISCLOSURE_STACK_TRACE": InformationDisclosureAnalyzer,
    # Forms
    "FORM_INSECURE_ACTION": HtmlFormAnalyzer,
    "FORM_INSECURE_ACTION_HTTP": HtmlFormAnalyzer,
    "FORM_MISSING_APPARENT_CSRF": HtmlFormAnalyzer,
    "FORM_CLEARTEXT_PASSWORD": HtmlFormAnalyzer,
    "FORM_PASSWORD_OVER_HTTP": HtmlFormAnalyzer,
    # Cache
    "CACHE_SENSITIVE_ENDPOINT": CacheBehaviorAnalyzer,
    "CACHE_SENSITIVE_NO_STORE": CacheBehaviorAnalyzer,
    # Insecure methods
    "METHOD_INSECURE_PERMITTED": HttpMethodsAnalyzer,
    "METHODS_INSECURE": HttpMethodsAnalyzer,
    "HTTP_METHOD_TRACE_ADVERTISED": HttpMethodsAnalyzer,
    "HTTP_STATE_CHANGING_METHODS_ADVERTISED": HttpMethodsAnalyzer,
    # Upgrade
    "HTTP_NO_HTTPS_UPGRADE": HttpUpgradeAnalyzer,
    "UPGRADE_NO_HTTPS_REDIRECT": HttpUpgradeAnalyzer,
    # Sensitive Files (Phase 3)
    "SENSITIVE_GIT_EXPOSED": SensitiveFilesAnalyzer,
    "SENSITIVE_ENV_EXPOSED": SensitiveFilesAnalyzer,
    "SENSITIVE_BACKUP_EXPOSED": SensitiveFilesAnalyzer,
    "SENSITIVE_CONFIG_EXPOSED": SensitiveFilesAnalyzer,
    "INFO_ROBOTS_TXT_DISCLOSURE": SensitiveFilesAnalyzer,
    # Auth & Credentials (Phase 3)
    "AUTH_CLEARTEXT_LOGIN_FORM": AuthConfigAnalyzer,
    "AUTH_BASIC_OVER_CLEARTEXT": AuthConfigAnalyzer,
    "AUTH_CREDENTIALS_IN_URL": AuthConfigAnalyzer,
}


@dataclass
class RetestResult:
    """Outcome of a single finding retest execution."""

    finding_id: str
    previous_status: FindingStatus
    new_status: FindingStatus
    outcome: str  # "RESOLVED", "PERSISTS", "CANNOT_VERIFY"
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))
    endpoint_url: str = ""
    previous_evidence: list[str] = field(default_factory=list)
    new_evidence: str = ""
    details: dict[str, Any] = field(default_factory=dict)


class RetestEngine:
    """Engine responsible for safely re-evaluating individual findings."""

    def __init__(
        self,
        repo: Repository,
        dns_resolver: DNSResolver | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.repo = repo
        self.dns_resolver = dns_resolver
        self.transport = transport

    def retest_finding(self, finding_id: str, analyst_note: str = "") -> RetestResult:
        """Execute a targeted safe check against the finding endpoint to verify remediation."""
        findings = self.repo.get_all_findings()
        matched = [f for f in findings if f.finding_id == finding_id]
        if not matched:
            raise ValueError(f"Finding with ID '{finding_id}' not found.")

        finding: Finding = matched[0]
        engagement: Engagement = self.repo.get_engagement(finding.engagement_id)
        if not engagement:
            raise ValueError(f"Parent engagement '{finding.engagement_id}' not found.")

        target_url = (
            finding.affected_urls[0]
            if finding.affected_urls
            else engagement.target_definition.normalized_url
        )

        # Store prior evidence
        prior_snippets = [item.snippet for item in finding.evidence_items]

        # Determine analyzer class
        analyzer_cls = RULE_ANALYZER_MAP.get(finding.rule_id)
        if not analyzer_cls:
            # Fallback based on rule prefix
            prefix = finding.rule_id.split("_")[0]
            if prefix in ("HEADER", "SEC"):
                analyzer_cls = SecurityHeadersAnalyzer
            elif prefix == "COOKIE":
                analyzer_cls = CookieSecurityAnalyzer
            elif prefix == "CORS":
                analyzer_cls = CorsPolicyAnalyzer
            elif prefix in ("DISCLOSURE", "SERVER", "INFO"):
                analyzer_cls = InformationDisclosureAnalyzer
            elif prefix == "FORM":
                analyzer_cls = HtmlFormAnalyzer
            elif prefix in ("METHOD", "METHODS"):
                analyzer_cls = HttpMethodsAnalyzer
            elif prefix in ("DIRECTORY", "DIR"):
                analyzer_cls = DirectoryListingAnalyzer
            elif prefix == "CACHE":
                analyzer_cls = CacheBehaviorAnalyzer
            elif prefix in ("TLS", "TRANS"):
                analyzer_cls = TlsHttpsAnalyzer
            elif prefix == "MIXED":
                analyzer_cls = MixedContentAnalyzer
            elif prefix in ("UPGRADE", "HTTP"):
                analyzer_cls = HttpUpgradeAnalyzer
            else:
                analyzer_cls = SecurityHeadersAnalyzer

        # Build ScopeGuard for engagement
        t = engagement.target_definition
        guard = ScopeGuard(
            target_url=t.normalized_url,
            allow_subdomains=t.allow_subdomains,
            allow_private_network=t.allow_private_network,
            allowed_ports=t.allowed_ports,
            additional_hostnames=t.additional_hostnames,
            dns_resolver=self.dns_resolver,
        )

        try:
            with GuardedHttpClient(scope_guard=guard, transport=self.transport) as client:
                try:
                    analyzer = analyzer_cls(client=client)  # type: ignore[call-arg]
                except TypeError:
                    analyzer = analyzer_cls()

                # Perform a single guarded GET/HEAD request to the affected URL
                response = client.get(target_url)

                endpoint = EndpointRecord(
                    url=str(response.url),
                    method="GET",
                    status_code=response.status_code,
                    content_type=response.content_type,
                    byte_size=response.byte_size,
                    headers=dict(response.headers),
                )

                # Run analyzer against re-fetched response
                raw_findings = analyzer.analyze(response, endpoint)

                # Check if the specific rule triggered again
                matching_new_findings = [rf for rf in raw_findings if rf.rule_id == finding.rule_id]

                if not matching_new_findings:
                    # Weakness no longer detected -> REMEDIATED
                    outcome = "RESOLVED"
                    new_status = FindingStatus.RESOLVED
                    new_evidence = f"Verified clean: Rule '{finding.rule_id}' no longer triggered on {target_url} (HTTP {response.status_code})."
                    note = f"Automated retest verified remediation: {analyst_note}".strip()
                    self.repo.update_finding_status(finding_id, new_status, notes=note)
                else:
                    # Weakness still present -> PERSISTS
                    outcome = "PERSISTS"
                    new_status = FindingStatus.OPEN
                    new_evidence = f"Vulnerability persists: {matching_new_findings[0].evidence}"
                    note = f"Automated retest detected persisting weakness: {analyst_note}".strip()
                    self.repo.update_finding_status(finding_id, new_status, notes=note)

                return RetestResult(
                    finding_id=finding_id,
                    previous_status=finding.status,
                    new_status=new_status,
                    outcome=outcome,
                    endpoint_url=target_url,
                    previous_evidence=prior_snippets,
                    new_evidence=new_evidence,
                    details={"status_code": response.status_code, "rule_id": finding.rule_id},
                )

        except Exception as exc:
            return RetestResult(
                finding_id=finding_id,
                previous_status=finding.status,
                new_status=finding.status,
                outcome="CANNOT_VERIFY",
                endpoint_url=target_url,
                previous_evidence=prior_snippets,
                new_evidence=f"Retest failed to connect or verify: {exc}",
                details={"error": str(exc)},
            )
