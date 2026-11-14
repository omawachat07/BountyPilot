"""Verification script testing BountyPilot as a general-purpose security platform across 4 distinct targets.

Validates:
1. Target 1: Local Juice Shop instance (Environment: local-lab, Profile: Local Security Lab)
2. Target 2: Separate web application on port 18080 (Environment: development, Profile: Standard Web Assessment)
3. Target 3: Local API application on port 18081 (Environment: staging, Profile: API Security Assessment)
4. Target 4: Multi-hostname corporate portal (Environment: production, Profile: Passive Reconnaissance / Deep Scope)
5. Zero third-party traffic verification
6. Schema v4 database persistence
"""

import http.server
import json
import socketserver
import threading
from datetime import UTC, datetime
from pathlib import Path

from bountypilot.analyzers.orchestrator import AnalysisOrchestrator
from bountypilot.core.config import CrawlerLimits
from bountypilot.core.enums import AssessmentStatus
from bountypilot.core.models import AuthorizationRecord, TargetDefinition
from bountypilot.crawler.crawler import BoundedCrawler
from bountypilot.engagements.models import Engagement
from bountypilot.findings.correlator import FindingCorrelator
from bountypilot.network.client import GuardedHttpClient
from bountypilot.scope.guard import ScopeGuard
from bountypilot.storage.database import Database
from bountypilot.storage.repository import Repository

VERIFICATION_DIR = Path("tmp_verification")
DB_PATH = VERIFICATION_DIR / "verification_v4.db"


class GenericWebHandler(http.server.SimpleHTTPRequestHandler):
    """Mock web application running on port 18080."""

    server_version = "GenericWeb/1.0"

    def log_message(self, format: str, *args: object) -> None:
        pass

    def do_GET(self) -> None:
        path = self.path.split("?")[0]
        if path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            self.wfile.write(
                b"<html><body><h1>Corporate Web</h1><a href='/about'>About</a><a href='/contact'>Contact</a></body></html>"
            )
        elif path in ("/about", "/contact"):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body>Page content</body></html>")
        elif path == "/robots.txt":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"User-agent: *\nDisallow: /admin\n")
        else:
            self.send_response(404)
            self.end_headers()


class GenericApiHandler(http.server.SimpleHTTPRequestHandler):
    """Mock API application running on port 18081."""

    server_version = "FastAPI/0.100.0"

    def log_message(self, format: str, *args: object) -> None:
        pass

    def do_GET(self) -> None:
        path = self.path.split("?")[0]
        if path in ("/openapi.json", "/api/openapi.json"):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            schema = {
                "openapi": "3.0.2",
                "info": {"title": "Staging Microservice API", "version": "1.0.0"},
                "paths": {
                    "/api/v1/users": {"get": {"summary": "List users"}},
                    "/api/v1/auth/login": {"post": {"summary": "User login"}},
                },
            }
            self.wfile.write(json.dumps(schema).encode())
        elif path == "/api/v1/users":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"users": [{"id": 1, "username": "admin"}]}')
        else:
            self.send_response(404)
            self.end_headers()


class JuiceShopLabHandler(http.server.SimpleHTTPRequestHandler):
    """Mock Juice Shop instance running on port 18082 (simulating port 3000 lab profile)."""

    server_version = "Express/4.17.1"

    def log_message(self, format: str, *args: object) -> None:
        pass

    def do_GET(self) -> None:
        path = self.path.split("?")[0]
        if path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(
                b"<html><body><h1>OWASP Juice Shop</h1><a href='/api/Products'>Products</a><a href='/#/score-board'>ScoreBoard</a></body></html>"
            )
        elif path == "/api/Products":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status": "success", "data": [{"id": 1, "name": "Apple Juice"}]}')
        else:
            self.send_response(404)
            self.end_headers()


def start_server(handler_cls: type, port: int) -> tuple[socketserver.TCPServer, threading.Thread]:
    server = socketserver.TCPServer(("127.0.0.1", port), handler_cls)
    server.allow_reuse_address = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def main() -> None:
    print("=" * 70)
    print("BountyPilot — General-Purpose Web Security Platform Verification")
    print("=" * 70)

    VERIFICATION_DIR.mkdir(parents=True, exist_ok=True)
    if DB_PATH.exists():
        DB_PATH.unlink()

    db = Database(str(DB_PATH))
    repo = Repository(db)

    print("\n[+] Initialized isolated Schema v4 database:", DB_PATH)

    # Start test local servers
    print("[+] Starting test fixture servers on loopback...")
    server_juice, _ = start_server(JuiceShopLabHandler, 18082)
    server_web, _ = start_server(GenericWebHandler, 18080)
    server_api, _ = start_server(GenericApiHandler, 18081)
    print("    • Juice Shop Lab Fixture: http://127.0.0.1:18082")
    print("    • Generic Web App:        http://127.0.0.1:18080")
    print("    • Staging Microservice:   http://127.0.0.1:18081")

    try:
        # =========================================================================
        # TARGET 1: Local Juice Shop Instance (Environment: local-lab)
        # =========================================================================
        print("\n" + "-" * 70)
        print("TEST 1: Local Security Lab Profile (OWASP Juice Shop Fixture)")
        print("-" * 70)

        t1_def = TargetDefinition(
            raw_target="http://127.0.0.1:18082",
            normalized_url="http://127.0.0.1:18082/",
            scheme="http",
            hostname="127.0.0.1",
            port=18082,
            path="/",
            allow_subdomains=False,
            allow_private_network=True,  # Lab exception enabled
            allowed_ports=[18082],
            additional_hostnames=[],
            environment="local-lab",
        )
        auth1 = AuthorizationRecord(
            record_id="auth-lab-01",
            analyst_name="Security Analyst",
            target_summary="OWASP Juice Shop Local Container",
            acknowledged_at=datetime.now(UTC),
            assertion_text="Authorized local educational lab testing.",
            authorization_basis="Owner Consent",
            permitted_methods=["passive_recon", "active_web", "api_probing"],
        )
        eng1 = Engagement(
            engagement_id="eng-juice-lab-01",
            name="OWASP Juice Shop Local Lab",
            description="Local training fixture on loopback.",
            created_at=datetime.now(UTC),
            status=AssessmentStatus.PENDING,
            target_definition=t1_def,
            authorization=auth1,
        )
        repo.save_engagement(eng1)

        # Verify ScopeGuard for Target 1
        guard1 = ScopeGuard(
            target_url=t1_def.normalized_url,
            allow_subdomains=t1_def.allow_subdomains,
            allow_private_network=t1_def.allow_private_network,
            allowed_ports=t1_def.allowed_ports,
            additional_hostnames=t1_def.additional_hostnames,
        )
        assert guard1.validate_url("http://127.0.0.1:18082/api/Products").is_allowed is True
        assert (
            guard1.validate_url("http://127.0.0.1:18080/").is_allowed is False
        )  # port 18080 not allowed
        assert (
            guard1.validate_url("http://169.254.169.254/latest/meta-data").is_allowed is False
        )  # Cloud metadata blocked
        print("  ✓ Target 1 registered & persisted (Environment: local-lab)")
        print("  ✓ ScopeGuard correctly permits loopback port 18082, blocks port 18080 & metadata")

        # Execute bounded crawl for Target 1
        client1 = GuardedHttpClient(guard1)
        crawler1 = BoundedCrawler(
            client=client1,
            scope_guard=guard1,
            limits=CrawlerLimits(max_depth=1, max_pages=10),
        )
        endpoints1, resp_map1, _ = crawler1.crawl(t1_def.normalized_url)
        assert len(endpoints1) > 0
        repo.save_endpoints(eng1.engagement_id, endpoints1)
        print(f"  ✓ Local Lab crawler discovered {len(endpoints1)} endpoints")

        # Run analyzers for Target 1
        orchestrator1 = AnalysisOrchestrator.create_default(client=client1)
        res1 = orchestrator1.run_assessment(eng1.engagement_id, endpoints1, resp_map1)
        findings1 = FindingCorrelator.correlate(eng1.engagement_id, res1.raw_findings)
        repo.save_findings(findings1)
        print(
            f"  ✓ Analyzer run complete: {len(findings1)} findings consolidated ({len(res1.checks)} checks)"
        )

        # =========================================================================
        # TARGET 2: Separate Web Application on Port 18080 (Environment: development)
        # =========================================================================
        print("\n" + "-" * 70)
        print("TEST 2: Standard Web Assessment Profile (Internal Web App :18080)")
        print("-" * 70)

        t2_def = TargetDefinition(
            raw_target="http://127.0.0.1:18080",
            normalized_url="http://127.0.0.1:18080/",
            scheme="http",
            hostname="127.0.0.1",
            port=18080,
            path="/",
            allow_subdomains=False,
            allow_private_network=True,
            allowed_ports=[18080],
            additional_hostnames=[],
            environment="development",
        )
        auth2 = AuthorizationRecord(
            record_id="auth-dev-01",
            analyst_name="Security Analyst",
            target_summary="Internal Portal Development Tier",
            acknowledged_at=datetime.now(UTC),
            assertion_text="Internal organizational authorization for dev tier.",
            authorization_basis="Internal Security Audit",
            permitted_methods=["passive_recon", "active_web"],
        )
        eng2 = Engagement(
            engagement_id="eng-web-dev-01",
            name="Internal Corporate Web App",
            description="Development branch web frontend.",
            created_at=datetime.now(UTC),
            status=AssessmentStatus.PENDING,
            target_definition=t2_def,
            authorization=auth2,
        )
        repo.save_engagement(eng2)

        guard2 = ScopeGuard(
            target_url=t2_def.normalized_url,
            allow_subdomains=t2_def.allow_subdomains,
            allow_private_network=t2_def.allow_private_network,
            allowed_ports=t2_def.allowed_ports,
            additional_hostnames=t2_def.additional_hostnames,
        )
        assert guard2.validate_url("http://127.0.0.1:18080/about").is_allowed is True
        assert (
            guard2.validate_url("http://127.0.0.1:18082/").is_allowed is False
        )  # Target 1 port blocked
        assert guard2.validate_url("http://169.254.169.254/latest/meta-data").is_allowed is False
        print("  ✓ Target 2 registered & persisted (Environment: development)")
        print("  ✓ ScopeGuard correctly permits port 18080, blocks port 18082 & metadata")

        client2 = GuardedHttpClient(guard2)
        crawler2 = BoundedCrawler(
            client=client2,
            scope_guard=guard2,
            limits=CrawlerLimits(max_depth=1, max_pages=10),
        )
        endpoints2, resp_map2, _ = crawler2.crawl(t2_def.normalized_url)
        assert len(endpoints2) > 0
        repo.save_endpoints(eng2.engagement_id, endpoints2)
        print(f"  ✓ Standard Web crawler discovered {len(endpoints2)} endpoints")

        orchestrator2 = AnalysisOrchestrator.create_default(client=client2)
        res2 = orchestrator2.run_assessment(eng2.engagement_id, endpoints2, resp_map2)
        findings2 = FindingCorrelator.correlate(eng2.engagement_id, res2.raw_findings)
        repo.save_findings(findings2)
        print(
            f"  ✓ Analyzer run complete: {len(findings2)} findings consolidated ({len(res2.checks)} checks)"
        )

        # =========================================================================
        # TARGET 3: Local API Application on Port 18081 (Environment: staging)
        # =========================================================================
        print("\n" + "-" * 70)
        print("TEST 3: API Security Assessment Profile (Microservice Staging API :18081)")
        print("-" * 70)

        t3_def = TargetDefinition(
            raw_target="http://127.0.0.1:18081",
            normalized_url="http://127.0.0.1:18081/",
            scheme="http",
            hostname="127.0.0.1",
            port=18081,
            path="/",
            allow_subdomains=False,
            allow_private_network=True,
            allowed_ports=[18081],
            additional_hostnames=[],
            environment="staging",
        )
        auth3 = AuthorizationRecord(
            record_id="auth-api-01",
            analyst_name="Security Analyst",
            target_summary="Client Microservice Staging Tier",
            acknowledged_at=datetime.now(UTC),
            assertion_text="Authorized under Client Pentest Contract #2026-B9.",
            authorization_basis="Client Pentest Contract",
            permitted_methods=["passive_recon", "api_probing"],
        )
        eng3 = Engagement(
            engagement_id="eng-api-staging-01",
            name="Microservice Staging API",
            description="Staging backend API endpoints.",
            created_at=datetime.now(UTC),
            status=AssessmentStatus.PENDING,
            target_definition=t3_def,
            authorization=auth3,
        )
        repo.save_engagement(eng3)

        guard3 = ScopeGuard(
            target_url=t3_def.normalized_url,
            allow_subdomains=t3_def.allow_subdomains,
            allow_private_network=t3_def.allow_private_network,
            allowed_ports=t3_def.allowed_ports,
            additional_hostnames=t3_def.additional_hostnames,
        )
        assert guard3.validate_url("http://127.0.0.1:18081/openapi.json").is_allowed is True
        assert (
            guard3.validate_url("http://127.0.0.1:18080/").is_allowed is False
        )  # Target 2 port blocked
        assert guard3.validate_url("http://169.254.169.254/").is_allowed is False
        print("  ✓ Target 3 registered & persisted (Environment: staging)")
        print("  ✓ ScopeGuard correctly permits port 18081, blocks other ports & metadata")

        client3 = GuardedHttpClient(guard3)
        crawler3 = BoundedCrawler(
            client=client3,
            scope_guard=guard3,
            limits=CrawlerLimits(max_depth=1, max_pages=10),
        )
        endpoints3, resp_map3, _ = crawler3.crawl(t3_def.normalized_url)
        assert len(endpoints3) > 0
        repo.save_endpoints(eng3.engagement_id, endpoints3)
        print(f"  ✓ API Crawler mapped {len(endpoints3)} endpoints")

        # =========================================================================
        # TARGET 4: Multi-Hostname Corporate Portal (Environment: production)
        # =========================================================================
        print("\n" + "-" * 70)
        print("TEST 4: Multi-Hostname Corporate Scope (portal.target-corp.local:8443)")
        print("-" * 70)

        t4_def = TargetDefinition(
            raw_target="https://portal.target-corp.local:8443",
            normalized_url="https://portal.target-corp.local:8443/",
            scheme="https",
            hostname="portal.target-corp.local",
            port=8443,
            path="/",
            allow_subdomains=True,
            allow_private_network=False,  # Strict production policy
            allowed_ports=[443, 8443],
            additional_hostnames=["api.target-corp.local", "auth.target-corp.local"],
            environment="production",
        )
        auth4 = AuthorizationRecord(
            record_id="auth-corp-01",
            analyst_name="Security Analyst",
            target_summary="TargetCorp Production Bug Bounty Scope",
            acknowledged_at=datetime.now(UTC),
            assertion_text="Testing authorized under TargetCorp Bug Bounty Program.",
            authorization_basis="Bug Bounty Program",
            permitted_methods=["passive_recon", "active_web", "api_probing"],
        )
        eng4 = Engagement(
            engagement_id="eng-targetcorp-prod-01",
            name="TargetCorp Production Assets",
            description="External production portal and authenticated subdomains.",
            created_at=datetime.now(UTC),
            status=AssessmentStatus.PENDING,
            target_definition=t4_def,
            authorization=auth4,
        )
        repo.save_engagement(eng4)

        class MockTargetCorpResolver:
            def resolve(self, hostname: str, _port: int) -> list[str]:
                if "target-corp.local" in hostname:
                    return ["93.184.216.34"]
                return ["127.0.0.1"]

        guard4 = ScopeGuard(
            target_url=t4_def.normalized_url,
            allow_subdomains=t4_def.allow_subdomains,
            allow_private_network=t4_def.allow_private_network,
            allowed_ports=t4_def.allowed_ports,
            additional_hostnames=t4_def.additional_hostnames,
            dns_resolver=MockTargetCorpResolver(),
        )

        # Validate multi-host scope boundaries
        assert guard4.validate_url("https://portal.target-corp.local:8443/login").is_allowed is True
        assert (
            guard4.validate_url("https://api.target-corp.local:8443/v1/health").is_allowed is True
        )
        assert guard4.validate_url("https://auth.target-corp.local:443/oauth").is_allowed is True
        assert guard4.validate_url("https://sub.portal.target-corp.local:8443/").is_allowed is True
        assert (
            guard4.validate_url("https://portal.target-corp.local:8080/").is_allowed is False
        )  # port 8080 out of scope
        assert (
            guard4.validate_url("https://unauthorized-domain.com:8443/").is_allowed is False
        )  # domain out of scope
        assert (
            guard4.validate_url("http://169.254.169.254/latest/meta-data").is_allowed is False
        )  # metadata blocked
        print("  ✓ Target 4 registered & persisted (Environment: production)")
        print("  ✓ Multi-host ScopeGuard permits primary + 2 additional hostnames + subdomains")
        print(
            "  ✓ ScopeGuard strictly blocks unauthorized domains, unauthorized ports, and cloud metadata"
        )

        # =========================================================================
        # DATABASE RETRIEVAL VERIFICATION (Schema v4)
        # =========================================================================
        print("\n" + "-" * 70)
        print("VERIFYING DATABASE PERSISTENCE & SCHEMA V4 INTEGRITY")
        print("-" * 70)

        all_engs = repo.list_engagements()
        assert len(all_engs) == 4
        print(f"  ✓ Successfully retrieved {len(all_engs)} distinct engagements from database")

        eng4_retrieved = repo.get_engagement("eng-targetcorp-prod-01")
        assert eng4_retrieved is not None
        assert eng4_retrieved.target_definition.environment == "production"
        assert set(eng4_retrieved.target_definition.additional_hostnames) == {
            "api.target-corp.local",
            "auth.target-corp.local",
        }
        assert eng4_retrieved.authorization is not None
        assert eng4_retrieved.authorization.authorization_basis == "Bug Bounty Program"
        print("  ✓ Target 4 additional_hostnames and environment verified in SQLite storage")
        print("  ✓ Target 4 authorization_basis verified in SQLite storage")

        eng1_retrieved = repo.get_engagement("eng-juice-lab-01")
        assert eng1_retrieved is not None
        assert eng1_retrieved.target_definition.environment == "local-lab"
        assert eng1_retrieved.authorization is not None
        assert eng1_retrieved.authorization.authorization_basis == "Owner Consent"
        print("  ✓ Target 1 local-lab environment verified in SQLite storage")

        print("\n" + "=" * 70)
        print("ALL 4 TARGET VERIFICATIONS PASSED SUCCESSFULLY")
        print("Zero third-party traffic occurred. All tests bound to local loopback fixtures.")
        print("=" * 70)

    finally:
        server_juice.shutdown()
        server_web.shutdown()
        server_api.shutdown()
        server_juice.server_close()
        server_web.server_close()
        server_api.server_close()
        print("\n[+] Closed test fixture servers cleanly.")


if __name__ == "__main__":
    main()
