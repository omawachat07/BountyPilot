"""Centralized ScopeGuard boundary enforcing strict target rules and SSRF protections."""

import ipaddress
from dataclasses import dataclass

from bountypilot.core.exceptions import (
    DNSRebindingError,
    OutOfScopeError,
    ProhibitedPortError,
    ScopeError,
    SSRFProtectionError,
)
from bountypilot.scope.ip_guard import BLOCKED_METADATA_IPS, is_cloud_metadata_hostname
from bountypilot.scope.normalizer import NormalizedURL, normalize_target_url
from bountypilot.scope.resolver import DNSResolver, StandardDNSResolver, validate_resolved_addresses


@dataclass(frozen=True)
class ScopeDecision:
    """Decision result from ScopeGuard evaluation."""

    is_allowed: bool
    reason: str
    normalized_url: NormalizedURL | None = None
    resolved_ip: str | None = None


class ScopeGuard:
    """
    Central security perimeter enforcing authorized targets, DNS safety, and redirect boundaries.

    No outbound HTTP request or redirect may bypass this guard.
    """

    def __init__(
        self,
        target_url: str,
        allow_subdomains: bool = False,
        allow_private_network: bool = False,
        allowed_ports: list[int] | None = None,
        dns_resolver: DNSResolver | None = None,
        additional_hostnames: list[str] | None = None,
    ) -> None:
        self.raw_target = target_url
        self.allow_subdomains = allow_subdomains
        self.allow_private_network = allow_private_network
        self.resolver = dns_resolver or StandardDNSResolver()
        self.additional_hostnames = {
            h.strip().lower() for h in (additional_hostnames or []) if h.strip()
        }

        # Normalize primary target
        self.target = normalize_target_url(target_url)

        # Allowed ports: defaults to primary target port plus standard scheme port
        self.allowed_ports = set(allowed_ports or [self.target.port])

        # Destination pinning cache: maps (hostname, port) -> verified first IP
        self._pinned_destinations: dict[tuple[str, int], str] = {}

    def _is_hostname_in_scope(self, candidate_host: str) -> tuple[bool, str]:
        """Check whether candidate hostname matches target boundary."""
        cand = candidate_host.lower()
        target_host = self.target.hostname.lower()

        if is_cloud_metadata_hostname(cand):
            return False, f"Hostname '{cand}' matches cloud metadata and is forbidden."

        try:
            ip = ipaddress.ip_address(cand)
            if ip in BLOCKED_METADATA_IPS:
                return False, f"Target IP '{cand}' matches cloud metadata and is forbidden."
        except ValueError:
            pass

        if cand == target_host or cand in self.additional_hostnames:
            return True, f"Hostname '{cand}' matches authorized target scope."

        if self.allow_subdomains:
            if cand.endswith("." + target_host) or any(
                cand.endswith("." + h) for h in self.additional_hostnames
            ):
                return True, f"Subdomain '{cand}' matches authorized target domain scope."
            return (
                False,
                f"Hostname '{cand}' is not a subdomain of authorized target '{target_host}'.",
            )

        return (
            False,
            f"Hostname '{cand}' does not match authorized target '{target_host}' (subdomains disabled).",
        )

    def _is_port_in_scope(self, candidate_port: int) -> tuple[bool, str]:
        """Check whether candidate port matches target boundary."""
        if candidate_port in self.allowed_ports:
            return True, f"Port {candidate_port} is in authorized ports list."
        return (
            False,
            f"Port {candidate_port} is not in authorized ports {sorted(self.allowed_ports)}.",
        )

    def validate_url(self, candidate_url: str) -> ScopeDecision:
        """
        Evaluate candidate URL against scope rules and resolve/validate destination IP.

        Performs:
        1. URL normalization and scheme validation.
        2. Hostname boundary check.
        3. Port boundary check.
        4. DNS resolution and SSRF address check.
        5. Destination pinning & DNS rebinding detection.
        """
        try:
            norm = normalize_target_url(candidate_url)
        except ScopeError as exc:
            return ScopeDecision(is_allowed=False, reason=str(exc))

        # Check hostname
        host_ok, host_reason = self._is_hostname_in_scope(norm.hostname)
        if not host_ok:
            return ScopeDecision(is_allowed=False, reason=host_reason, normalized_url=norm)

        # Check port
        port_ok, port_reason = self._is_port_in_scope(norm.port)
        if not port_ok:
            return ScopeDecision(is_allowed=False, reason=port_reason, normalized_url=norm)

        # DNS resolution and SSRF defense
        try:
            resolved_ips = self.resolver.resolve(norm.hostname, norm.port)
        except Exception as exc:
            return ScopeDecision(
                is_allowed=False,
                reason=f"DNS resolution failed: {exc}",
                normalized_url=norm,
            )

        ips_valid, ip_reason, validated_ips = validate_resolved_addresses(
            resolved_ips,
            allow_private_network=self.allow_private_network,
        )
        if not ips_valid:
            return ScopeDecision(
                is_allowed=False,
                reason=f"SSRF violation: {ip_reason}",
                normalized_url=norm,
            )

        primary_ip = validated_ips[0]

        # DNS Rebinding / Pinning check:
        # If this destination was already resolved, ensure the resolution has not shifted to an unverified address
        pin_key = (norm.hostname, norm.port)
        if pin_key in self._pinned_destinations:
            pinned_ip = self._pinned_destinations[pin_key]
            if pinned_ip not in validated_ips:
                return ScopeDecision(
                    is_allowed=False,
                    reason=(
                        f"DNS Rebinding detected! Host '{norm.hostname}' previously resolved to {pinned_ip}, "
                        f"but new resolution returned {validated_ips}."
                    ),
                    normalized_url=norm,
                )
        else:
            self._pinned_destinations[pin_key] = primary_ip

        return ScopeDecision(
            is_allowed=True,
            reason="Target is in scope and verified against SSRF boundaries.",
            normalized_url=norm,
            resolved_ip=primary_ip,
        )

    def assert_in_scope(self, candidate_url: str) -> ScopeDecision:
        """Validate candidate URL, raising a specific ScopeError if rejected."""
        decision = self.validate_url(candidate_url)
        if not decision.is_allowed:
            if "SSRF violation" in decision.reason or "cloud metadata" in decision.reason:
                raise SSRFProtectionError(decision.reason)
            elif "DNS Rebinding" in decision.reason:
                raise DNSRebindingError(decision.reason)
            elif "Port" in decision.reason:
                raise ProhibitedPortError(decision.reason)
            else:
                raise OutOfScopeError(decision.reason)
        return decision

    def validate_redirect(self, current_url: str, redirect_target: str) -> ScopeDecision:
        """
        Validate a redirect location from current_url to redirect_target.

        Handles relative redirect resolution and ensures destination remains strictly in scope.
        """
        import urllib.parse

        # Resolve relative redirect against current_url
        absolute_redirect = urllib.parse.urljoin(current_url, redirect_target)
        return self.validate_url(absolute_redirect)
