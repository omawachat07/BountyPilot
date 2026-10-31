"""Core definitions, configurations, enums, and models."""

from bountypilot.core.config import BountyPilotConfig, CrawlerLimits, NetworkLimits
from bountypilot.core.enums import (
    AssessmentStatus,
    AuditEventType,
    CheckStatus,
    Confidence,
    FindingStatus,
    PermittedMethod,
    Severity,
)
from bountypilot.core.exceptions import (
    BountyPilotError,
    CrawlerError,
    NetworkError,
    OutOfScopeError,
    ProhibitedMethodError,
    ScopeError,
    SSRFProtectionError,
    StorageError,
)
from bountypilot.core.models import (
    AuditEvent,
    AuthorizationRecord,
    TargetDefinition,
    generate_uuid,
    utc_now,
)

__all__ = [
    "AssessmentStatus",
    "AuditEvent",
    "AuditEventType",
    "AuthorizationRecord",
    "BountyPilotConfig",
    "BountyPilotError",
    "CheckStatus",
    "Confidence",
    "CrawlerError",
    "CrawlerLimits",
    "FindingStatus",
    "NetworkError",
    "NetworkLimits",
    "OutOfScopeError",
    "PermittedMethod",
    "ProhibitedMethodError",
    "ScopeError",
    "SSRFProtectionError",
    "Severity",
    "StorageError",
    "TargetDefinition",
    "generate_uuid",
    "utc_now",
]
