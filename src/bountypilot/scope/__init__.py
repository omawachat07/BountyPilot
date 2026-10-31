"""Scope enforcement, URL normalization, and SSRF defense package."""

from bountypilot.scope.guard import ScopeDecision, ScopeGuard
from bountypilot.scope.ip_guard import evaluate_ip_address, is_cloud_metadata_hostname
from bountypilot.scope.normalizer import NormalizedURL, normalize_target_url
from bountypilot.scope.resolver import (
    DNSResolver,
    MockDNSResolver,
    StandardDNSResolver,
    validate_resolved_addresses,
)

__all__ = [
    "DNSResolver",
    "MockDNSResolver",
    "NormalizedURL",
    "ScopeDecision",
    "ScopeGuard",
    "StandardDNSResolver",
    "evaluate_ip_address",
    "is_cloud_metadata_hostname",
    "normalize_target_url",
    "validate_resolved_addresses",
]
