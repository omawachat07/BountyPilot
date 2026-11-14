"""Passive Subdomain Discovery and Asset Enumeration (Phase 2)."""

import logging
from typing import Any

import httpx

from bountypilot.core.exceptions import OutOfScopeError
from bountypilot.recon.models import DiscoveredAsset, generate_uuid, utc_now
from bountypilot.scope.guard import ScopeGuard

logger = logging.getLogger(__name__)


class PassiveSubdomainDiscovery:
    """
    Discovers domain assets using passive sources (Certificate Transparency via crt.sh)
    and user-supplied hostname lists.

    CRITICAL SAFETY INVARIANT:
    All discovered assets are recorded as 'unverified'. No automated active network probing
    is conducted against discovered assets without explicit scope authorization.
    """

    def __init__(self, timeout: float = 10.0, user_agent: str = "BountyPilot-Recon/0.2.0") -> None:
        self.timeout = timeout
        self.user_agent = user_agent

    def _normalize_candidate_host(self, raw_host: str) -> str:
        """Strip wildcards, whitespace, protocols, and ports from host string."""
        h = raw_host.strip().lower()
        if h.startswith("*."):
            h = h[2:]
        if "://" in h:
            h = h.split("://", 1)[1]
        if "/" in h:
            h = h.split("/", 1)[0]
        if ":" in h:
            h = h.split(":", 1)[0]
        return h.strip(".")

    def import_user_hostnames(
        self,
        domain: str,
        hostnames: list[str],
        engagement_id: str,
        scope_guard: ScopeGuard | None = None,
    ) -> list[DiscoveredAsset]:
        """
        Import a user-provided list of hostnames and evaluate each against scope rules.
        """
        assets: list[DiscoveredAsset] = []
        seen: set[str] = set()
        clean_base = self._normalize_candidate_host(domain)

        for raw in hostnames:
            norm = self._normalize_candidate_host(raw)
            if not norm or norm in seen:
                continue
            seen.add(norm)

            is_in_scope = False
            scope_reason = f"Candidate '{norm}' evaluated against base '{clean_base}'"

            if scope_guard is not None:
                is_in_scope, scope_reason = scope_guard._is_hostname_in_scope(norm)

            assets.append(
                DiscoveredAsset(
                    asset_id=generate_uuid(),
                    engagement_id=engagement_id,
                    hostname=norm,
                    source="user_import",
                    verification_status="unverified",
                    resolved_ips=[],
                    is_in_scope=is_in_scope,
                    scope_reason=scope_reason,
                    discovered_at=utc_now(),
                )
            )

        return assets

    def discover_from_crt_sh(
        self,
        domain: str,
        engagement_id: str,
        scope_guard: ScopeGuard | None = None,
        client: httpx.Client | None = None,
    ) -> list[DiscoveredAsset]:
        """
        Query public Certificate Transparency logs via crt.sh API.
        Extracts subdomains registered in historical and active TLS certificates.
        """
        clean_domain = self._normalize_candidate_host(domain)
        if not clean_domain:
            return []

        import ipaddress

        try:
            ipaddress.ip_address(clean_domain)
            logger.info(
                "Target %s is an IP address; skipping CRT.sh certificate search.", clean_domain
            )
            return []
        except ValueError:
            pass

        if scope_guard is not None:
            # Check if domain itself is authorized
            ok, reason = scope_guard._is_hostname_in_scope(clean_domain)
            if not ok:
                raise OutOfScopeError(f"Passive subdomain discovery refused: {reason}")

        url = f"https://crt.sh/?q=%.{clean_domain}&output=json"
        headers = {"User-Agent": self.user_agent, "Accept": "application/json"}

        raw_entries: list[dict[str, Any]] = []

        try:
            if client is not None:
                resp = client.get(url, headers=headers, timeout=self.timeout)
                if resp.status_code == 200:
                    raw_entries = resp.json()
            else:
                with httpx.Client(timeout=self.timeout, follow_redirects=True) as http_client:
                    resp = http_client.get(url, headers=headers)
                    if resp.status_code == 200:
                        raw_entries = resp.json()
        except Exception as exc:
            logger.warning("crt.sh CT log query for %s failed: %s", clean_domain, exc)
            return []

        discovered_hosts: set[str] = set()

        for entry in raw_entries:
            name_val = entry.get("name_value")
            if not name_val:
                continue
            # name_value can contain multiple hostnames separated by newlines
            for line in str(name_val).split("\n"):
                clean = self._normalize_candidate_host(line)
                if clean and clean.endswith(clean_domain):
                    discovered_hosts.add(clean)

        # Evaluate each discovered hostname against scope boundaries
        assets: list[DiscoveredAsset] = []
        for host in sorted(discovered_hosts):
            is_in_scope = False
            scope_reason = "Subdomains not permitted by target policy"

            if scope_guard is not None:
                is_in_scope, scope_reason = scope_guard._is_hostname_in_scope(host)

            assets.append(
                DiscoveredAsset(
                    asset_id=generate_uuid(),
                    engagement_id=engagement_id,
                    hostname=host,
                    source="crt_sh",
                    verification_status="unverified",
                    resolved_ips=[],
                    is_in_scope=is_in_scope,
                    scope_reason=scope_reason,
                    discovered_at=utc_now(),
                )
            )

        return assets

    def run(
        self,
        domain: str,
        engagement_id: str,
        scope_guard: ScopeGuard | None = None,
        additional_hostnames: list[str] | None = None,
        client: httpx.Client | None = None,
    ) -> list[DiscoveredAsset]:
        """
        Execute passive subdomain discovery combining CT logs and supplied hostnames.
        """
        all_assets: list[DiscoveredAsset] = []
        seen_hosts: set[str] = set()

        # 1. CT logs
        ct_assets = self.discover_from_crt_sh(
            domain=domain,
            engagement_id=engagement_id,
            scope_guard=scope_guard,
            client=client,
        )
        for a in ct_assets:
            if a.hostname not in seen_hosts:
                seen_hosts.add(a.hostname)
                all_assets.append(a)

        # 2. User supplied hostnames
        if additional_hostnames:
            user_assets = self.import_user_hostnames(
                domain=domain,
                hostnames=additional_hostnames,
                engagement_id=engagement_id,
                scope_guard=scope_guard,
            )
            for a in user_assets:
                if a.hostname not in seen_hosts:
                    seen_hosts.add(a.hostname)
                    all_assets.append(a)

        return all_assets
