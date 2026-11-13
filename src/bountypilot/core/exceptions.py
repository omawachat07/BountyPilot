"""Exception hierarchy for BountyPilot."""


class BountyPilotError(Exception):
    """Base exception for all BountyPilot errors."""

    def __init__(self, message: str, details: dict[str, object] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details = details or {}


# Scope and Authorization Exceptions
class ScopeError(BountyPilotError):
    """Base error for scope boundary and target evaluation failures."""


class OutOfScopeError(ScopeError):
    """Raised when a URL, host, port, or path is outside the authorized scope."""


class SSRFProtectionError(ScopeError):
    """Raised when an address attempts to target cloud metadata, link-local, or forbidden networks."""


class InvalidTargetError(ScopeError):
    """Raised when a target specification is invalid (e.g. invalid scheme, userinfo present)."""


class ProhibitedSchemeError(ScopeError):
    """Raised when a scheme other than http or https is supplied."""


class ProhibitedPortError(ScopeError):
    """Raised when a port is not permitted by scope."""


class ProhibitedAddressError(ScopeError):
    """Raised when an IP address is blocked by policy (loopback, private without opt-in, metadata)."""


class DNSResolutionError(ScopeError):
    """Raised when DNS resolution fails or returns no valid addresses."""


class DNSRebindingError(ScopeError):
    """Raised when DNS resolution rebinds to an unauthorized or conflicting address."""


class AuthorizationError(BountyPilotError):
    """Raised when an assessment action is attempted without valid explicit authorization."""


# Network Exceptions
class NetworkError(BountyPilotError):
    """Base error for network engine operations."""


class ProhibitedMethodError(NetworkError):
    """Raised when an analyzer attempts a prohibited HTTP method (POST, PUT, DELETE, TRACE, etc.)."""


class RequestBudgetExceededError(NetworkError):
    """Raised when the maximum allowed request budget for an engagement or check is exceeded."""


class RateLimitExceededError(NetworkError):
    """Raised when request rate limits are hit."""


class ResponseTooLargeError(NetworkError):
    """Raised when a response exceeds the maximum allowed byte length."""


class MaxRedirectsExceededError(NetworkError):
    """Raised when redirect hop count exceeds the safe limit."""


class ConnectionFailedError(NetworkError):
    """Raised when an HTTP connection fails safely."""


class TLSValidationError(NetworkError):
    """Raised when TLS validation fails or certificate verification is rejected."""


# Storage & Crawler Exceptions
class StorageError(BountyPilotError):
    """Base error for persistence operations."""


class RecordNotFoundError(StorageError):
    """Raised when a requested database record does not exist."""


class DatabaseIntegrityError(StorageError):
    """Raised when a database constraint or integrity error occurs."""


class CrawlerError(BountyPilotError):
    """Base error for crawler operations."""


class ReportError(BountyPilotError):
    """Base error for report generation."""


# Reconnaissance Exceptions
class ReconError(BountyPilotError):
    """Base error for reconnaissance module operations."""


class ToolAdapterError(ReconError):
    """Raised when an external tool adapter encounters an execution error."""


class ToolNotFoundError(ToolAdapterError):
    """Raised when an external CLI binary is not installed or found on PATH."""


class PortScanError(ReconError):
    """Raised when an authorized port scan fails or encountered invalid state."""
