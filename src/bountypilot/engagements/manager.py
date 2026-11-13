"""Engagement lifecycle management and authorization recording."""

from bountypilot.core.enums import AssessmentStatus, AuditEventType
from bountypilot.core.exceptions import AuthorizationError, RecordNotFoundError
from bountypilot.core.models import AuditEvent, AuthorizationRecord, TargetDefinition
from bountypilot.engagements.models import Engagement
from bountypilot.scope.guard import ScopeGuard
from bountypilot.scope.normalizer import normalize_target_url
from bountypilot.scope.resolver import DNSResolver


class EngagementManager:
    """In-memory engagement manager (also backs CLI and connects to SQLite storage in M7)."""

    def __init__(self) -> None:
        self._engagements: dict[str, Engagement] = {}
        self._audit_events: dict[str, list[AuditEvent]] = {}

    def create_engagement(
        self,
        name: str,
        raw_target: str,
        description: str = "",
        allow_subdomains: bool = False,
        allow_private_network: bool = False,
        allowed_ports: list[int] | None = None,
    ) -> Engagement:
        """Create a new assessment engagement and normalize its target boundary."""
        norm = normalize_target_url(raw_target)

        target_def = TargetDefinition(
            raw_target=raw_target,
            normalized_url=norm.url,
            scheme=norm.scheme,
            hostname=norm.hostname,
            port=norm.port,
            path=norm.path,
            allow_subdomains=allow_subdomains,
            allow_private_network=allow_private_network,
            allowed_ports=allowed_ports or [norm.port],
        )

        engagement = Engagement(
            name=name,
            description=description,
            target_definition=target_def,
            status=AssessmentStatus.PENDING,
        )

        self._engagements[engagement.engagement_id] = engagement
        self._audit_events[engagement.engagement_id] = []

        self.record_audit_event(
            engagement_id=engagement.engagement_id,
            event_type=AuditEventType.ENGAGEMENT_CREATED,
            description=f"Engagement '{name}' created for target {norm.origin}.",
            details={
                "target_url": norm.url,
                "allow_subdomains": allow_subdomains,
                "allow_private_network": allow_private_network,
                "allowed_ports": target_def.allowed_ports,
            },
        )

        return engagement

    def record_authorization(
        self,
        engagement_id: str,
        analyst_name: str,
        assertion_text: str | None = None,
    ) -> AuthorizationRecord:
        """Record explicit authorization confirmation from analyst."""
        engagement = self.get_engagement(engagement_id)

        auth_record = AuthorizationRecord(
            analyst_name=analyst_name,
            target_summary=engagement.target_definition.normalized_url,
        )
        if assertion_text:
            auth_record.assertion_text = assertion_text

        engagement.authorization = auth_record

        self.record_audit_event(
            engagement_id=engagement_id,
            event_type=AuditEventType.AUTHORIZATION_RECORDED,
            description=f"Explicit authorization asserted by analyst '{analyst_name}'.",
            details={
                "analyst_name": analyst_name,
                "record_id": auth_record.record_id,
                "acknowledged_at": auth_record.acknowledged_at.isoformat(),
            },
        )

        return auth_record

    def get_engagement(self, engagement_id: str) -> Engagement:
        """Retrieve engagement by ID or raise RecordNotFoundError."""
        if engagement_id not in self._engagements:
            raise RecordNotFoundError(f"Engagement '{engagement_id}' not found.")
        return self._engagements[engagement_id]

    def list_engagements(self) -> list[Engagement]:
        """List all registered engagements."""
        return list(self._engagements.values())

    def delete_engagement(self, engagement_id: str) -> bool:
        """Delete engagement and associated audit history."""
        if engagement_id not in self._engagements:
            raise RecordNotFoundError(f"Engagement '{engagement_id}' not found.")

        del self._engagements[engagement_id]
        if engagement_id in self._audit_events:
            del self._audit_events[engagement_id]
        return True

    def create_scope_guard(
        self,
        engagement_id: str,
        dns_resolver: DNSResolver | None = None,
        enforce_authorization: bool = True,
    ) -> ScopeGuard:
        """
        Instantiate ScopeGuard for the engagement target.

        Raises AuthorizationError if enforce_authorization is True and authorization is missing.
        """
        engagement = self.get_engagement(engagement_id)
        if enforce_authorization and not engagement.is_authorized:
            raise AuthorizationError(
                f"Engagement '{engagement.name}' lacks explicit authorization acknowledgement."
            )

        target = engagement.target_definition
        return ScopeGuard(
            target_url=target.normalized_url,
            allow_subdomains=target.allow_subdomains,
            allow_private_network=target.allow_private_network,
            allowed_ports=target.allowed_ports,
            additional_hostnames=target.additional_hostnames,
            dns_resolver=dns_resolver,
        )

    def record_audit_event(
        self,
        engagement_id: str,
        event_type: AuditEventType,
        description: str,
        details: dict[str, object] | None = None,
    ) -> AuditEvent:
        """Append an audit event to the engagement log."""
        event = AuditEvent(
            engagement_id=engagement_id,
            event_type=event_type,
            description=description,
            details=details or {},
        )
        if engagement_id not in self._audit_events:
            self._audit_events[engagement_id] = []
        self._audit_events[engagement_id].append(event)
        return event

    def get_audit_history(self, engagement_id: str) -> list[AuditEvent]:
        """Retrieve audit history for an engagement."""
        return list(self._audit_events.get(engagement_id, []))
