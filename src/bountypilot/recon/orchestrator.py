"""Reconnaissance Orchestrator coordinating full multi-module assessment (Phase 2)."""

import logging
from typing import TYPE_CHECKING, Any

from bountypilot.core.enums import AuditEventType
from bountypilot.core.exceptions import AuthorizationError
from bountypilot.core.models import AuditEvent
from bountypilot.engagements.models import Engagement
from bountypilot.network.client import GuardedHttpClient
from bountypilot.recon.adapters import (
    DnsxAdapter,
    HttpxCliAdapter,
    NaabuAdapter,
    SubfinderAdapter,
)
from bountypilot.recon.dns import DNSReconEngine
from bountypilot.recon.models import ReconSummary
from bountypilot.recon.ports import BoundedPortScanner
from bountypilot.recon.subdomains import PassiveSubdomainDiscovery
from bountypilot.recon.tech import TechnologyFingerprinter
from bountypilot.recon.tls import TLSInspector
from bountypilot.scope.guard import ScopeGuard

if TYPE_CHECKING:
    from bountypilot.storage.repository import Repository

logger = logging.getLogger(__name__)


class ReconOrchestrator:
    """
    Coordinates multi-module security reconnaissance for an authorized engagement.

    Pipeline:
    1. ScopeGuard initialization and explicit authorization check.
    2. DNS reconnaissance (A, AAAA, CNAME, MX, NS, TXT, SPF, DMARC, AXFR).
    3. Passive subdomain discovery (Certificate Transparency, user lists).
    4. Real TLS certificate inspection (X.509, SANs, expiration, fingerprints).
    5. Bounded port and service discovery (strictly authorized ports only).
    6. HTTP technology fingerprinting (headers, cookies, DOM, favicon).
    7. Persistent storage and audit trail emission.
    """

    def __init__(
        self,
        engagement: Engagement,
        repository: "Repository",
        scope_guard: ScopeGuard | None = None,
        http_client: GuardedHttpClient | None = None,
        dns_engine: DNSReconEngine | None = None,
        tls_inspector: TLSInspector | None = None,
        subdomain_engine: PassiveSubdomainDiscovery | None = None,
        port_scanner: BoundedPortScanner | None = None,
        tech_fingerprinter: TechnologyFingerprinter | None = None,
    ) -> None:
        self.engagement = engagement
        self.repo = repository
        self.target = engagement.target_definition

        # Scope guard
        self.scope_guard = scope_guard or ScopeGuard(
            target_url=self.target.normalized_url,
            allow_subdomains=self.target.allow_subdomains,
            allow_private_network=self.target.allow_private_network,
            allowed_ports=self.target.allowed_ports or [self.target.port],
            additional_hostnames=self.target.additional_hostnames,
        )

        # HTTP Client
        self.client = http_client or GuardedHttpClient(scope_guard=self.scope_guard)

        # Recon engines
        self.dns_engine = dns_engine or DNSReconEngine()
        self.tls_inspector = tls_inspector or TLSInspector()
        self.subdomain_engine = subdomain_engine or PassiveSubdomainDiscovery()
        self.port_scanner = port_scanner or BoundedPortScanner()
        self.tech_fingerprinter = tech_fingerprinter or TechnologyFingerprinter()

    def _log_audit_event(
        self, event_type: AuditEventType, description: str, details: dict[str, Any]
    ) -> None:
        """Record immutable audit event in repository."""
        event = AuditEvent(
            engagement_id=self.engagement.engagement_id,
            event_type=event_type,
            description=description,
            details=details,
        )
        self.repo.save_audit_event(event)

    def run_recon(
        self,
        additional_subdomains: list[str] | None = None,
        ports_to_scan: list[int] | None = None,
    ) -> ReconSummary:
        """
        Execute full authorized reconnaissance workflow.
        """
        if not self.engagement.is_authorized:
            raise AuthorizationError(
                f"Engagement '{self.engagement.engagement_id}' lacks explicit authorization."
            )

        eng_id = self.engagement.engagement_id
        target_host = self.target.hostname
        target_port = self.target.port

        self._log_audit_event(
            AuditEventType.RECON_STARTED,
            f"Initiating security reconnaissance for target '{self.target.normalized_url}'.",
            {"hostname": target_host, "port": target_port, "scheme": self.target.scheme},
        )

        # 1. DNS Reconnaissance
        logger.info("Executing DNS reconnaissance for %s", target_host)
        dns_result = self.dns_engine.run(
            target_host=target_host,
            engagement_id=eng_id,
            target_id="recon_dns",
            scope_guard=self.scope_guard,
        )
        if dns_result.records:
            self.repo.save_dns_records(dns_result.records)
        if dns_result.observations:
            self.repo.save_dns_observations(dns_result.observations)

        # Optional Dnsx augmentation if available
        dnsx_adapter = DnsxAdapter()
        if dnsx_adapter.is_available:
            try:
                dnsx_res = dnsx_adapter.run(
                    target=target_host, engagement_id=eng_id, scope_guard=self.scope_guard
                )
                if "records" in dnsx_res.metadata and dnsx_res.metadata["records"]:
                    self.repo.save_dns_records(dnsx_res.metadata["records"])
            except Exception as exc:
                logger.debug("Dnsx augmentation skipped safely: %s", exc)

        self._log_audit_event(
            AuditEventType.RECON_DNS_COMPLETED,
            f"DNS reconnaissance completed: {len(dns_result.records)} records, {len(dns_result.observations)} observations.",
            {
                "records_count": len(dns_result.records),
                "observations_count": len(dns_result.observations),
            },
        )

        # 2. Passive Subdomain Discovery
        discovered_assets = []
        if self.target.allow_subdomains or additional_subdomains:
            logger.info("Executing passive subdomain discovery for %s", target_host)
            discovered_assets = self.subdomain_engine.run(
                domain=target_host,
                engagement_id=eng_id,
                scope_guard=self.scope_guard,
                additional_hostnames=additional_subdomains,
            )
            if discovered_assets:
                self.repo.save_discovered_assets(discovered_assets)

            # Optional Subfinder augmentation if available
            subfinder_adapter = SubfinderAdapter()
            if subfinder_adapter.is_available:
                try:
                    sf_res = subfinder_adapter.run(
                        target=target_host, engagement_id=eng_id, scope_guard=self.scope_guard
                    )
                    if "assets" in sf_res.metadata and sf_res.metadata["assets"]:
                        self.repo.save_discovered_assets(sf_res.metadata["assets"])
                        discovered_assets.extend(sf_res.metadata["assets"])
                except Exception as exc:
                    logger.debug("Subfinder augmentation skipped safely: %s", exc)

            self._log_audit_event(
                AuditEventType.RECON_SUBDOMAINS_DISCOVERED,
                f"Passive asset enumeration completed: {len(discovered_assets)} hostnames discovered.",
                {"assets_count": len(discovered_assets)},
            )

        # 3. Real TLS Certificate Inspection
        tls_certs = []
        if self.target.scheme.lower() == "https" or target_port in (443, 8443):
            logger.info("Executing TLS certificate inspection for %s:%d", target_host, target_port)
            try:
                cert_info = self.tls_inspector.inspect(
                    hostname=target_host,
                    port=target_port,
                    engagement_id=eng_id,
                    scope_guard=self.scope_guard,
                )
                self.repo.save_tls_certificate(cert_info)
                tls_certs.append(cert_info)

                self._log_audit_event(
                    AuditEventType.RECON_TLS_COMPLETED,
                    f"TLS certificate inspection completed: Subject '{cert_info.subject_dn}', expires in {cert_info.days_until_expiration} days.",
                    {"sha256": cert_info.sha256_fingerprint, "is_expired": cert_info.is_expired},
                )
            except Exception as exc:
                logger.warning("TLS inspection error for %s:%d: %s", target_host, target_port, exc)

        # 4. Bounded Port & Service Discovery
        # Enforce authorized ports: default to authorized target ports
        candidate_ports = ports_to_scan or self.target.allowed_ports or [target_port]
        # Intersect with common ports if target has broad permission, or stick strictly to allowed_ports
        approved_ports = [p for p in candidate_ports if p in self.scope_guard.allowed_ports]
        if not approved_ports:
            approved_ports = [target_port]

        logger.info(
            "Executing bounded port discovery for %s on ports %s", target_host, approved_ports
        )
        port_results = self.port_scanner.scan_ports(
            hostname=target_host,
            ports=approved_ports,
            engagement_id=eng_id,
            scope_guard=self.scope_guard,
        )
        if port_results:
            self.repo.save_port_services(port_results)

        # Optional Naabu augmentation if available
        naabu_adapter = NaabuAdapter()
        if naabu_adapter.is_available:
            try:
                naabu_res = naabu_adapter.run(
                    target=target_host, engagement_id=eng_id, ports=approved_ports
                )
                if "ports" in naabu_res.metadata and naabu_res.metadata["ports"]:
                    self.repo.save_port_services(naabu_res.metadata["ports"])
                    port_results.extend(naabu_res.metadata["ports"])
            except Exception as exc:
                logger.debug("Naabu augmentation skipped safely: %s", exc)

        self._log_audit_event(
            AuditEventType.RECON_PORTS_SCANNED,
            f"Port discovery completed for {len(port_results)} ports.",
            {"open_ports": [p.port for p in port_results if p.state == "open"]},
        )

        # 5. Technology Fingerprinting
        tech_fingerprints = []
        try:
            logger.info(
                "Executing technology fingerprinting against %s", self.target.normalized_url
            )
            # Safe probe via GuardedHttpClient
            resp = self.client.get(self.target.normalized_url)

            # Try to fetch favicon if possible
            favicon_bytes: bytes | None = None
            try:
                fav_url = f"{self.target.scheme}://{target_host}:{target_port}/favicon.ico"
                fav_resp = self.client.get(fav_url)
                if fav_resp.status_code == 200 and fav_resp.content:
                    favicon_bytes = fav_resp.content
            except Exception:
                pass

            # Extract Set-Cookie headers
            raw_cookies = []
            for k, v in resp.headers.items():
                if k.lower() == "set-cookie":
                    raw_cookies.append(v)

            tech_fingerprints = self.tech_fingerprinter.analyze_response(
                url=self.target.normalized_url,
                _status_code=resp.status_code,
                headers=dict(resp.headers),
                cookies=raw_cookies,
                body_text=resp.text,
                engagement_id=eng_id,
                favicon_bytes=favicon_bytes,
            )
            if tech_fingerprints:
                self.repo.save_technology_fingerprints(tech_fingerprints)

            # Optional Httpx CLI augmentation if available
            httpx_adapter = HttpxCliAdapter()
            if httpx_adapter.is_available:
                try:
                    httpx_res = httpx_adapter.run(
                        target=self.target.normalized_url, engagement_id=eng_id
                    )
                    if "technologies" in httpx_res.metadata and httpx_res.metadata["technologies"]:
                        self.repo.save_technology_fingerprints(httpx_res.metadata["technologies"])
                        tech_fingerprints.extend(httpx_res.metadata["technologies"])
                except Exception as exc:
                    logger.debug("Httpx CLI augmentation skipped safely: %s", exc)

            self._log_audit_event(
                AuditEventType.RECON_TECH_IDENTIFIED,
                f"Technology fingerprinting identified {len(tech_fingerprints)} technology components.",
                {"technologies": [t.tech_name for t in tech_fingerprints]},
            )
        except Exception as exc:
            logger.warning("Technology fingerprinting probe failed: %s", exc)

        self._log_audit_event(
            AuditEventType.RECON_COMPLETED,
            "Reconnaissance assessment completed successfully.",
            {
                "dns_records": len(dns_result.records),
                "tls_certs": len(tls_certs),
                "discovered_assets": len(discovered_assets),
                "port_services": len(port_results),
                "technologies": len(tech_fingerprints),
            },
        )

        return self.repo.get_recon_summary(eng_id)
