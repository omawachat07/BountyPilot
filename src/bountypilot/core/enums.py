"""Core enums for BountyPilot."""

from enum import StrEnum


class Severity(StrEnum):
    """Vulnerability or observation severity rating."""

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFORMATIONAL = "Informational"


class Confidence(StrEnum):
    """Confidence level of the recorded finding."""

    CONFIRMED = "Confirmed"
    LIKELY = "Likely"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFORMATIONAL = "Informational"
    MANUAL_VERIFICATION = "Needs Manual Verification"


class FindingStatus(StrEnum):
    """Lifecycle status of a recorded finding."""

    OPEN = "Open"
    ACCEPTED_RISK = "Accepted Risk"
    RESOLVED = "Resolved"
    FALSE_POSITIVE = "False Positive"


class AssessmentStatus(StrEnum):
    """Status of an assessment run."""

    PENDING = "Pending"
    RUNNING = "Running"
    COMPLETED = "Completed"
    FAILED = "Failed"
    CANCELLED = "Cancelled"


class CheckStatus(StrEnum):
    """Status of an individual security check execution."""

    PASSED = "Passed"
    FAILED = "Failed"
    INCOMPLETE = "Incomplete"
    SKIPPED = "Skipped"
    MANUAL_REVIEW = "Manual Review"


class PermittedMethod(StrEnum):
    """Permitted safe HTTP methods for passive/non-destructive assessment."""

    GET = "GET"
    HEAD = "HEAD"
    OPTIONS = "OPTIONS"


class AuditEventType(StrEnum):
    """Types of audit log events recorded for an engagement."""

    ENGAGEMENT_CREATED = "ENGAGEMENT_CREATED"
    AUTHORIZATION_RECORDED = "AUTHORIZATION_RECORDED"
    SCOPE_VALIDATED = "SCOPE_VALIDATED"
    ASSESSMENT_STARTED = "ASSESSMENT_STARTED"
    ASSESSMENT_COMPLETED = "ASSESSMENT_COMPLETED"
    ASSESSMENT_FAILED = "ASSESSMENT_FAILED"
    FINDING_CREATED = "FINDING_CREATED"
    FINDING_UPDATED = "FINDING_UPDATED"
    ENGAGEMENT_DELETED = "ENGAGEMENT_DELETED"
    SCOPE_REJECTION = "SCOPE_REJECTION"
    RECON_STARTED = "RECON_STARTED"
    RECON_DNS_COMPLETED = "RECON_DNS_COMPLETED"
    RECON_TLS_COMPLETED = "RECON_TLS_COMPLETED"
    RECON_SUBDOMAINS_DISCOVERED = "RECON_SUBDOMAINS_DISCOVERED"
    RECON_PORTS_SCANNED = "RECON_PORTS_SCANNED"
    RECON_TECH_IDENTIFIED = "RECON_TECH_IDENTIFIED"
    RECON_COMPLETED = "RECON_COMPLETED"
    RECON_FAILED = "RECON_FAILED"
