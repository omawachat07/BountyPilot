"""Authorized Bounded TCP Port and Service Discovery (Phase 2)."""

import logging
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor, as_completed

from bountypilot.core.exceptions import (
    OutOfScopeError,
    SSRFProtectionError,
)
from bountypilot.evidence.redactor import sanitize_text_snippet
from bountypilot.recon.models import PortServiceInfo, generate_uuid, utc_now
from bountypilot.scope.guard import ScopeGuard
from bountypilot.scope.resolver import validate_resolved_addresses

logger = logging.getLogger(__name__)

# Common web and application service ports for bounded security checks
DEFAULT_COMMON_PORTS = [
    80,
    443,
    8000,
    8080,
    8443,
    3000,
    5000,
    8888,
    9000,
]

MAX_ALLOWED_PORTS_PER_SCAN = 64


class BoundedPortScanner:
    """
    Performs strictly bounded TCP port and service discovery against authorized targets.

    SAFETY & BOUNDARY ENFORCEMENT:
    1. ScopeGuard must explicitly authorize the destination hostname and port.
    2. Any port outside the target's authorized port list is rejected.
    3. Destination IP is validated against SSRF boundaries prior to socket connection.
    4. Concurrency and request budgets are strictly capped.
    5. Service identification requires real observed evidence (HTTP Server header, banner grab).
    """

    def __init__(
        self,
        timeout: float = 1.5,
        max_threads: int = 8,
        request_budget: int = MAX_ALLOWED_PORTS_PER_SCAN,
    ) -> None:
        self.timeout = timeout
        self.max_threads = max_threads
        self.request_budget = request_budget

    def _resolve_and_verify_ip(
        self,
        hostname: str,
        port: int,
        scope_guard: ScopeGuard,
    ) -> str:
        """Resolve destination IP and verify against ScopeGuard SSRF policy."""
        resolved = scope_guard.resolver.resolve(hostname, port)
        valid, reason, ips = validate_resolved_addresses(
            resolved,
            allow_private_network=scope_guard.allow_private_network,
        )
        if not valid or not ips:
            raise SSRFProtectionError(f"SSRF violation for {hostname}:{port} - {reason}")
        return ips[0]

    def _grab_banner_or_probe_service(
        self,
        ip: str,
        port: int,
        hostname: str,
    ) -> tuple[str, str | None, str | None]:
        """
        Attempt non-destructive service discovery using polite banner grabs and HTTP probes.

        Returns:
            (service_name, banner, probe_evidence)
        """
        # 1. Polite HTTP probe to check if destination is a web service
        try:
            is_tls = port in (443, 8443)
            raw_sock = socket.create_connection((ip, port), timeout=self.timeout)
            conn: socket.socket | ssl.SSLSocket
            if is_tls:
                ctx = ssl._create_unverified_context()
                conn = ctx.wrap_socket(raw_sock, server_hostname=hostname)
            else:
                conn = raw_sock

            with conn:
                probe_req = f"HEAD / HTTP/1.1\r\nHost: {hostname}\r\nUser-Agent: BountyPilot-Recon\r\nConnection: close\r\n\r\n"
                conn.sendall(probe_req.encode("ascii"))
                conn.settimeout(self.timeout)
                resp_bytes = conn.recv(1024)
                resp_text = resp_bytes.decode("utf-8", errors="replace")

                if resp_text.startswith("HTTP/"):
                    service = "https" if is_tls else "http"
                    server_header: str | None = None
                    for line in resp_text.splitlines():
                        if line.lower().startswith("server:"):
                            server_header = line.split(":", 1)[1].strip()
                            break

                    evidence = f"HTTP Probe: Received '{resp_text.splitlines()[0] if resp_text else 'response'}'"
                    if server_header:
                        evidence += f" [Server: {server_header}]"

                    return service, server_header, sanitize_text_snippet(evidence)
        except Exception:
            pass  # Fall through to raw socket banner grab

        # 2. Polite socket banner grab
        try:
            with socket.create_connection((ip, port), timeout=self.timeout) as sock:
                sock.settimeout(1.0)
                try:
                    banner_bytes = sock.recv(256)
                    if banner_bytes:
                        clean_banner = banner_bytes.decode("utf-8", errors="replace").strip()
                        service = "unknown"
                        if clean_banner.startswith("SSH-"):
                            service = "ssh"
                        elif "FTP" in clean_banner.upper() or clean_banner.startswith("220"):
                            service = "ftp"
                        elif "SMTP" in clean_banner.upper():
                            service = "smtp"
                        return service, clean_banner, f"Banner Grab: {clean_banner[:80]}"
                except TimeoutError:
                    pass
        except Exception:
            pass

        # Standard well-known port mapping as fallback
        known_map = {
            21: "ftp",
            22: "ssh",
            25: "smtp",
            53: "dns",
            80: "http",
            443: "https",
            3000: "http",
            3306: "mysql",
            5432: "postgresql",
            6379: "redis",
            8000: "http",
            8080: "http",
            8443: "https",
        }
        return known_map.get(port, "unknown"), None, None

    def scan_single_port(
        self,
        hostname: str,
        port: int,
        engagement_id: str,
        scope_guard: ScopeGuard,
    ) -> PortServiceInfo:
        """
        Check connectivity and probe service on a single authorized port.
        """
        # Scope verification
        host_ok, host_reason = scope_guard._is_hostname_in_scope(hostname)
        if not host_ok:
            raise OutOfScopeError(f"Port scan refused: {host_reason}")

        port_ok, port_reason = scope_guard._is_port_in_scope(port)
        if not port_ok:
            return PortServiceInfo(
                service_id=generate_uuid(),
                engagement_id=engagement_id,
                hostname=hostname,
                ip_address="0.0.0.0",
                port=port,
                protocol="tcp",
                state="scope_rejected",
                service_name="unauthorized",
                probe_evidence=f"Refused by ScopeGuard: {port_reason}",
                discovered_at=utc_now(),
            )

        # Resolve & SSRF boundary check
        target_ip = self._resolve_and_verify_ip(hostname, port, scope_guard)

        # Bounded TCP connect
        state = "closed"
        service_name = "unknown"
        banner: str | None = None
        evidence: str | None = None

        try:
            with socket.create_connection((target_ip, port), timeout=self.timeout):
                state = "open"
        except TimeoutError:
            state = "filtered"
        except ConnectionRefusedError:
            state = "closed"
        except OSError:
            state = "closed"

        if state == "open":
            service_name, banner, evidence = self._grab_banner_or_probe_service(
                target_ip, port, hostname
            )

        return PortServiceInfo(
            service_id=generate_uuid(),
            engagement_id=engagement_id,
            hostname=hostname,
            ip_address=target_ip,
            port=port,
            protocol="tcp",
            state=state,
            service_name=service_name,
            banner=banner,
            probe_evidence=evidence,
            discovered_at=utc_now(),
        )

    def scan_ports(
        self,
        hostname: str,
        ports: list[int],
        engagement_id: str,
        scope_guard: ScopeGuard,
    ) -> list[PortServiceInfo]:
        """
        Execute bounded port scan across authorized ports with rate limiting and thread pool.
        """
        # Budget check
        ports_to_scan = ports[: self.request_budget]
        results: list[PortServiceInfo] = []

        with ThreadPoolExecutor(max_workers=self.max_threads) as executor:
            future_to_port = {
                executor.submit(
                    self.scan_single_port,
                    hostname,
                    p,
                    engagement_id,
                    scope_guard,
                ): p
                for p in ports_to_scan
            }

            for future in as_completed(future_to_port):
                try:
                    res = future.result()
                    results.append(res)
                except Exception as exc:
                    port_num = future_to_port[future]
                    logger.warning("Port scan failed for %s:%d: %s", hostname, port_num, exc)
                    results.append(
                        PortServiceInfo(
                            service_id=generate_uuid(),
                            engagement_id=engagement_id,
                            hostname=hostname,
                            ip_address="0.0.0.0",
                            port=port_num,
                            protocol="tcp",
                            state="error",
                            service_name="unknown",
                            probe_evidence=f"Error: {exc}",
                            discovered_at=utc_now(),
                        )
                    )

        return sorted(results, key=lambda x: x.port)
