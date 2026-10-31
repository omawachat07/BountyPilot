"""DNS resolution, validation, and destination pinning interface."""

import socket
from typing import Protocol

from bountypilot.core.exceptions import DNSResolutionError
from bountypilot.scope.ip_guard import evaluate_ip_address, is_cloud_metadata_hostname


class DNSResolver(Protocol):
    """Protocol for DNS resolution implementations."""

    def resolve(self, hostname: str, port: int) -> list[str]:
        """Resolve a hostname to a list of unique IP address strings."""
        ...


class StandardDNSResolver:
    """Standard system DNS resolver using socket.getaddrinfo."""

    def resolve(self, hostname: str, port: int) -> list[str]:
        """Resolve hostname using system getaddrinfo."""
        if is_cloud_metadata_hostname(hostname):
            raise DNSResolutionError(
                f"Hostname '{hostname}' matches cloud metadata service and is blocked."
            )

        try:
            # Look up IPv4 and IPv6 stream sockets
            addr_info = socket.getaddrinfo(
                hostname,
                port,
                family=socket.AF_UNSPEC,
                type=socket.SOCK_STREAM,
            )
        except (socket.gaierror, socket.herror) as exc:
            raise DNSResolutionError(f"Failed to resolve hostname '{hostname}': {exc}") from exc

        ips: list[str] = []
        for item in addr_info:
            sockaddr = item[4]
            ip = str(sockaddr[0])
            if ip not in ips:
                ips.append(ip)

        if not ips:
            raise DNSResolutionError(f"No IP addresses resolved for hostname '{hostname}'.")

        return ips


class MockDNSResolver:
    """Mock DNS resolver for deterministic security and rebinding testing."""

    def __init__(self, host_map: dict[str, list[str]] | None = None) -> None:
        self.host_map: dict[str, list[str]] = host_map or {}
        self.resolution_counts: dict[str, int] = {}

    def set_host(self, hostname: str, ips: list[str]) -> None:
        """Register or update mock IP mapping for a host."""
        self.host_map[hostname.lower()] = ips

    def resolve(self, hostname: str, _port: int = 0) -> list[str]:
        """Resolve from mock table or simulate rebind sequence."""
        clean_host = hostname.lower()
        if is_cloud_metadata_hostname(clean_host):
            raise DNSResolutionError(
                f"Hostname '{clean_host}' matches cloud metadata service and is blocked."
            )

        self.resolution_counts[clean_host] = self.resolution_counts.get(clean_host, 0) + 1

        if clean_host in self.host_map:
            return list(self.host_map[clean_host])

        # If IP address string was passed directly
        try:
            socket.inet_aton(hostname)
            return [hostname]
        except OSError:
            pass

        raise DNSResolutionError(f"Mock DNS: Hostname '{hostname}' could not be resolved.")


def validate_resolved_addresses(
    ips: list[str],
    allow_private_network: bool = False,
) -> tuple[bool, str, list[str]]:
    """
    Validate all resolved IP addresses. Fail closed if ANY IP violates policy.

    Returns:
        (is_valid: bool, rejection_reason: str, validated_ips: list[str])
    """
    if not ips:
        return False, "No IP addresses provided for validation.", []

    validated: list[str] = []
    for ip in ips:
        allowed, reason = evaluate_ip_address(ip, allow_private_network=allow_private_network)
        if not allowed:
            return False, f"Resolution returned prohibited address ({ip}): {reason}", []
        validated.append(ip)

    return True, "All resolved addresses passed SSRF safety checks.", validated
