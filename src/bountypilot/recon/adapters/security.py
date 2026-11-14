"""Mandatory authorization and network controls for external security tool adapters."""

import ipaddress
import logging
import urllib.parse
from typing import Any

from bountypilot.core.enums import AuditEventType
from bountypilot.core.exceptions import (
    AuthorizationError,
    ProhibitedPortError,
    ScopeError,
    SSRFProtectionError,
)
from bountypilot.core.models import AuditEvent
from bountypilot.engagements.models import Engagement
from bountypilot.scope.guard import ScopeDecision, ScopeGuard
from bountypilot.scope.ip_guard import BLOCKED_METADATA_IPS, is_cloud_metadata_hostname

logger = logging.getLogger(__name__)

# Conservative platform ceilings for external tool executions
MAX_EXTERNAL_RATE_LIMIT = 20.0
MAX_EXTERNAL_TIMEOUT_SECONDS = 300.0
MAX_PORT_BUDGET = 100


class AdapterSecurityEnforcer:
    """
    Central security gate enforcing authorization, scope boundaries, and SSRF restrictions
    across all external CLI tool adapters.
    """

    @staticmethod
    def validate_adapter_execution(
        engagement: Engagement,
        target_input: str,
        scope_guard: ScopeGuard,
        ports: list[int] | None = None,
    ) -> ScopeDecision:
        """
        Validate that the target, ports, and network destination are strictly authorized.

        Raises:
            AuthorizationError: If the parent engagement lacks explicit analyst authorization.
            ScopeError: If the target input violates the engagement's scope boundary.
            SSRFProtectionError: If destination resolves to cloud metadata or prohibited private IP.
            ProhibitedPortError: If any requested port is not explicitly authorized.
        """
        # 1. Verify engagement is active and authorized
        if not engagement.is_authorized:
            raise AuthorizationError(
                f"Engagement '{engagement.engagement_id}' has not been explicitly authorized by an analyst."
            )

        # 2. Validate ports first against allowed_ports and maximum port budget
        if ports is not None:
            if len(ports) > MAX_PORT_BUDGET:
                raise ProhibitedPortError(
                    f"Requested {len(ports)} ports exceeds the maximum external port budget of {MAX_PORT_BUDGET}."
                )
            for p in ports:
                if p not in scope_guard.allowed_ports:
                    raise ProhibitedPortError(
                        f"Port {p} is not authorized for target. Permitted ports: {scope_guard.allowed_ports}"
                    )

        # 3. Extract and normalize hostname and scheme
        clean_input = target_input.strip()
        if not clean_input.startswith(("http://", "https://")):
            port_part = (
                f":{ports[0]}" if (ports and len(ports) == 1 and ":" not in clean_input) else ""
            )
            scheme = "http" if (scope_guard and scope_guard.allow_private_network) else "https"
            url_to_test = f"{scheme}://{clean_input}{port_part}/"
        else:
            url_to_test = clean_input

        parsed = urllib.parse.urlsplit(url_to_test)
        hostname = (parsed.hostname or "").lower()

        # 4. Block cloud metadata hostnames or IP addresses immediately
        if is_cloud_metadata_hostname(hostname) or hostname in BLOCKED_METADATA_IPS:
            raise SSRFProtectionError(
                f"Destination '{hostname}' is a protected cloud metadata endpoint and is strictly prohibited."
            )

        # 5. ScopeGuard URL evaluation
        decision = scope_guard.validate_url(url_to_test)
        if not decision.is_allowed:
            if (
                "SSRF violation" in decision.reason
                or "cloud metadata" in decision.reason.lower()
                or "private" in decision.reason.lower()
            ):
                raise SSRFProtectionError(
                    f"Target '{target_input}' triggered SSRF protection: {decision.reason}"
                )
            raise ScopeError(
                f"Target '{target_input}' violates authorized scope boundary: {decision.reason}"
            )

        # 6. Secondary validation of destination IP addresses
        if decision.resolved_ip:
            resolved_ip_str = decision.resolved_ip
            if resolved_ip_str in BLOCKED_METADATA_IPS:
                raise SSRFProtectionError(
                    f"Target '{hostname}' resolved to prohibited cloud metadata IP ({resolved_ip_str})."
                )

            try:
                ip_obj = ipaddress.ip_address(resolved_ip_str)
                if ip_obj.is_private and not engagement.target_definition.allow_private_network:
                    raise SSRFProtectionError(
                        f"Target '{hostname}' resolved to private network IP ({resolved_ip_str}) "
                        "without explicit allow_private_network authorization."
                    )
                if ip_obj.is_loopback and not engagement.target_definition.allow_private_network:
                    raise SSRFProtectionError(
                        f"Target '{hostname}' resolved to loopback IP ({resolved_ip_str}) without authorization."
                    )
            except ValueError:
                pass

        return decision

    @staticmethod
    def clamp_rate_limit(requested: float) -> float:
        """Clamp rate limit to platform safety maximum."""
        if requested <= 0:
            return 1.0
        return min(requested, MAX_EXTERNAL_RATE_LIMIT)

    @staticmethod
    def clamp_timeout(requested: float) -> float:
        """Clamp timeout to platform safety ceiling."""
        if requested <= 0:
            return 60.0
        return min(requested, MAX_EXTERNAL_TIMEOUT_SECONDS)

    @staticmethod
    def create_audit_record(
        engagement_id: str,
        tool_name: str,
        target: str,
        parameters: dict[str, Any],
    ) -> AuditEvent:
        """Construct audit event recording tool execution parameters."""
        return AuditEvent(
            engagement_id=engagement_id,
            event_type=AuditEventType.RECON_STARTED,
            description=f"External security tool '{tool_name}' invoked against '{target}'.",
            details={
                "tool": tool_name,
                "target": target,
                "parameters": parameters,
            },
        )
