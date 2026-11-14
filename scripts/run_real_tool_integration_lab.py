"""Real-tool integration test procedure using an explicitly authorized local lab target.

Executes genuine external CLI tools against an authorized local mock server
when tools are installed in PATH. Reports honest availability and execution telemetry.
"""

import http.server
import logging
import threading
import time

from bountypilot.core.enums import AssessmentStatus
from bountypilot.core.models import AuthorizationRecord, TargetDefinition
from bountypilot.engagements.models import Engagement
from bountypilot.recon.adapters import (
    AdapterSecurityEnforcer,
    DnsxAdapter,
    HttpxCliAdapter,
    KatanaAdapter,
    NaabuAdapter,
    NmapAdapter,
    NucleiAdapter,
    NucleiTemplatePolicy,
    SubfinderAdapter,
    ToolRegistry,
)
from bountypilot.scope.guard import ScopeGuard

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("RealToolIntegrationLab")

LAB_PORT = 18080
LAB_HOST = "127.0.0.1"


class LabTargetHandler(http.server.SimpleHTTPRequestHandler):
    """Local mock target server simulating common web services."""

    def do_GET(self) -> None:
        if self.path == "/.git/HEAD":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"ref: refs/heads/master\n")
        elif self.path == "/.env":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"APP_ENV=lab\nDB_PORT=5432\n")
        elif self.path == "/robots.txt":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"User-agent: *\nDisallow: /admin\n")
        else:
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Server", "BountyPilot-Lab/1.0")
            self.end_headers()
            self.wfile.write(
                b"<html><head><title>BountyPilot Authorized Lab</title></head><body><h1>Lab Target</h1></body></html>"
            )

    def log_message(self, format: str, *args: object) -> None:
        pass  # Suppress console logging during lab execution


def start_local_lab_server() -> http.server.ThreadingHTTPServer:
    """Start threaded loopback server for authorized local testing."""
    server = http.server.ThreadingHTTPServer((LAB_HOST, LAB_PORT), LabTargetHandler)
    server.allow_reuse_address = True
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    time.sleep(0.5)
    return server


def run_integration_procedure() -> None:
    """Execute real-tool integration verification against authorized lab target."""
    print("=" * 70)
    print("  BountyPilot — Real Tool Integration Test Procedure (Phase 4A)")
    print("=" * 70)

    statuses = ToolRegistry.get_statuses()
    print("\n[1] External Tool Availability on Host:")
    for s in statuses:
        status_str = f"AVAILABLE (version {s.version})" if s.available else "NOT FOUND IN PATH"
        print(f"  • {s.display_name:30} : {status_str}")

    available_tools = [s for s in statuses if s.available]
    if not available_tools:
        print("\n[NOTICE] No external ProjectDiscovery or ZAP binaries found on system PATH.")
        print("  BountyPilot's native Python engine will run 100% of assessments independently.")
        print("\n  To install the optional tools for real CLI integration:")
        print("    go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.2.4")
        print("    go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.6.5")
        print("    go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@v1.1.6")
        print("    go install -v github.com/projectdiscovery/httpx/cmd/httpx@v1.6.0")
        print("    go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@v2.3.1")
        print("=" * 70)
        return

    # Start authorized lab server
    print("\n[2] Spinning up authorized loopback lab server at http://127.0.0.1:18080/ ...")
    server = start_local_lab_server()

    target_def = TargetDefinition(
        raw_target=f"http://{LAB_HOST}:{LAB_PORT}",
        normalized_url=f"http://{LAB_HOST}:{LAB_PORT}/",
        scheme="http",
        hostname=LAB_HOST,
        port=LAB_PORT,
        allow_subdomains=False,
        allow_private_network=True,  # Explicitly required for loopback lab
        allowed_ports=[LAB_PORT],
    )
    auth = AuthorizationRecord(
        analyst_name="Lab Automated Verifier",
        target_summary=f"http://{LAB_HOST}:{LAB_PORT}/",
    )
    eng = Engagement(
        name="Phase 4A Real Tool Lab",
        target_definition=target_def,
        authorization=auth,
        status=AssessmentStatus.COMPLETED,
    )
    guard = ScopeGuard(
        target_url=target_def.normalized_url,
        allow_subdomains=False,
        allow_private_network=True,
        allowed_ports=[LAB_PORT],
    )

    print("\n[3] Executing Available Real Tools against Authorized Lab Target:")

    # 1. Httpx CLI
    httpx_adapter = HttpxCliAdapter()
    if httpx_adapter.is_available:
        print("  --> Executing real 'httpx' CLI probe...")
        AdapterSecurityEnforcer.validate_adapter_execution(eng, target_def.normalized_url, guard)
        res = httpx_adapter.run(target=target_def.normalized_url, engagement_id=eng.engagement_id)
        print(
            f"      Exit Code: {res.exit_code}, Status: {res.status.value}, Duration: {res.duration_seconds:.2f}s"
        )
        print(f"      Discovered Endpoints: {len(res.metadata.get('endpoints', []))}")

    # 2. Katana Crawler
    katana_adapter = KatanaAdapter()
    if katana_adapter.is_available:
        print("  --> Executing real 'katana' web crawler...")
        AdapterSecurityEnforcer.validate_adapter_execution(eng, target_def.normalized_url, guard)
        res = katana_adapter.run(
            target=target_def.normalized_url, engagement_id=eng.engagement_id, crawl_timeout=15.0
        )
        print(
            f"      Exit Code: {res.exit_code}, Status: {res.status.value}, Duration: {res.duration_seconds:.2f}s"
        )
        print(f"      Discovered Routes: {len(res.metadata.get('endpoints', []))}")

    # 3. Naabu Port Scanner
    naabu_adapter = NaabuAdapter()
    if naabu_adapter.is_available:
        print("  --> Executing real 'naabu' TCP connect scan on port 18080...")
        AdapterSecurityEnforcer.validate_adapter_execution(eng, LAB_HOST, guard, ports=[LAB_PORT])
        res = naabu_adapter.run(target=LAB_HOST, engagement_id=eng.engagement_id, ports=[LAB_PORT])
        print(
            f"      Exit Code: {res.exit_code}, Status: {res.status.value}, Duration: {res.duration_seconds:.2f}s"
        )
        print(f"      Open Ports Found: {[p.port for p in res.metadata.get('ports', [])]}")

    # 4. Nmap Security Scanner
    nmap_adapter = NmapAdapter()
    if nmap_adapter.is_available:
        print("  --> Executing real 'nmap' unprivileged TCP connect scan (-sT)...")
        AdapterSecurityEnforcer.validate_adapter_execution(eng, LAB_HOST, guard, ports=[LAB_PORT])
        res = nmap_adapter.run(target=LAB_HOST, engagement_id=eng.engagement_id, ports=[LAB_PORT])
        print(
            f"      Exit Code: {res.exit_code}, Status: {res.status.value}, Duration: {res.duration_seconds:.2f}s"
        )
        print(f"      Services Detected: {[p.service_name for p in res.metadata.get('ports', [])]}")

    # 3. Nuclei
    nuclei_adapter = NucleiAdapter()
    if nuclei_adapter.is_available:
        print("  --> Executing real 'nuclei' template scan...")
        policy = NucleiTemplatePolicy(allowed_tags=["exposure", "config"], disable_interactsh=True)
        AdapterSecurityEnforcer.validate_adapter_execution(eng, target_def.normalized_url, guard)
        res = nuclei_adapter.run(
            target=target_def.normalized_url,
            engagement_id=eng.engagement_id,
            policy=policy,
            timeout=45.0,
        )
        print(
            f"      Exit Code: {res.exit_code}, Status: {res.status.value}, Duration: {res.duration_seconds:.2f}s"
        )
        print(f"      Findings Identified: {len(res.metadata.get('findings', []))}")

    # 4. Dnsx & Subfinder (Passive/Domain based)
    subfinder_adapter = SubfinderAdapter()
    if subfinder_adapter.is_available:
        print("  --> Subfinder is available for passive domain discovery.")

    dnsx_adapter = DnsxAdapter()
    if dnsx_adapter.is_available:
        print("  --> Dnsx is available for structured DNS queries.")

    server.shutdown()
    print("\n[4] Real Tool Lab Verification Complete.")
    print("=" * 70)


if __name__ == "__main__":
    run_integration_procedure()
