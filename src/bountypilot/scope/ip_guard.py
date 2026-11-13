"""IP address classification and SSRF defense module."""

import ipaddress

# Cloud metadata addresses that must NEVER be accessed under any circumstance
BLOCKED_METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("100.100.100.200"),
    ipaddress.ip_address("fd00:ec2::254"),
}

BLOCKED_HOSTNAMES = {
    "metadata.google.internal",
    "metadata.internal",
    "instance-data",
}


def is_cloud_metadata_hostname(hostname: str) -> bool:
    """Check if hostname matches known cloud metadata hosts."""
    clean_host = hostname.strip().lower()
    return clean_host in BLOCKED_HOSTNAMES or clean_host.endswith(".metadata.google.internal")


def evaluate_ip_address(
    ip_str: str,
    allow_private_network: bool = False,
) -> tuple[bool, str]:
    """
    Evaluate an IP address against SSRF boundaries and network policies.

    Returns:
        (is_allowed: bool, reason: str)
    """
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False, f"Invalid IP address format: {ip_str}"

    # 1. Unconditionally reject cloud metadata IP addresses
    if ip in BLOCKED_METADATA_IPS:
        return False, f"Access to cloud metadata service ({ip}) is strictly forbidden."

    # 2. Reject link-local addresses (e.g. 169.254.0.0/16, fe80::/10)
    if ip.is_link_local:
        return False, f"Access to link-local address ({ip}) is prohibited."

    # 3. Handle loopback (127.0.0.0/8, ::1)
    # Note: In IPv6 (RFC 4291), ::1 has both is_loopback=True and is_reserved=True.
    # We evaluate loopback first so explicit private lab opt-in applies correctly.
    if ip.is_loopback:
        if allow_private_network:
            return True, f"Loopback address ({ip}) permitted under explicit lab opt-in."
        return (
            False,
            f"Access to loopback address ({ip}) is prohibited. Enable private lab opt-in if testing local servers.",
        )

    # 4. Reject multicast, reserved, or unspecified addresses
    if ip.is_multicast:
        return False, f"Access to multicast address ({ip}) is prohibited."
    if ip.is_unspecified:
        return False, f"Access to unspecified address ({ip}) is prohibited."
    if ip.is_reserved:
        return False, f"Access to reserved address ({ip}) is prohibited."

    # 5. Handle private addresses (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7)
    if ip.is_private:
        if allow_private_network:
            return True, f"Private address ({ip}) permitted under explicit lab opt-in."
        return (
            False,
            f"Access to private network address ({ip}) is prohibited. Enable private lab opt-in for internal targets.",
        )

    # 6. Global public address
    return True, f"Public IP address ({ip}) validated."
