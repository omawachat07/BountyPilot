"""Capture comprehensive high-resolution screenshots of the BountyPilot React Workbench & Public Landing."""

import contextlib
import os
import threading
import time
from pathlib import Path

import uvicorn
from playwright.sync_api import sync_playwright

from bountypilot.api.app import app
from bountypilot.api.database import get_database
from bountypilot.core.enums import AssessmentStatus, Confidence, FindingStatus, Severity
from bountypilot.core.models import AuthorizationRecord, TargetDefinition
from bountypilot.crawler.models import EndpointRecord
from bountypilot.engagements.models import Engagement
from bountypilot.findings.models import EvidenceItem, Finding
from bountypilot.storage.database import Database
from bountypilot.storage.repository import Repository

SCREENSHOT_DIR = Path(__file__).resolve().parent.parent / "docs" / "screenshots"
SCREENSHOT_DIR.mkdir(parents=True, exist_ok=True)


class ServerThread(threading.Thread):
    def __init__(self, host: str, port: int):
        super().__init__(daemon=True)
        self.host = host
        self.port = port
        self.config = uvicorn.Config(app, host=host, port=port, log_level="warning")
        self.server = uvicorn.Server(self.config)

    def run(self):
        self.server.run()

    def stop(self):
        self.server.should_exit = True


def seed_database(db_file: str):
    db = Database(db_file)
    db.init_schema()
    repo = Repository(db)

    # Authorized Target
    target = TargetDefinition(
        raw_target="http://127.0.0.1:3000",
        normalized_url="http://127.0.0.1:3000/",
        scheme="http",
        hostname="127.0.0.1",
        port=3000,
        allow_subdomains=False,
        allow_private_network=True,
        allowed_ports=[3000],
    )
    auth = AuthorizationRecord(
        analyst_name="Jane Doe, Lead Auditor",
        target_summary="http://127.0.0.1:3000/",
        assertion_text="Explicit legal authorization granted for OWASP Juice Shop defensive assessment.",
    )
    eng = Engagement(
        name="OWASP Juice Shop Authorized Lab Assessment",
        description="Controlled security assessment of Juice Shop v17.1.1 web tier and API routes.",
        target_definition=target,
        authorization=auth,
        status=AssessmentStatus.COMPLETED,
    )
    repo.save_engagement(eng)

    # Routes
    routes = [
        EndpointRecord(
            url="http://127.0.0.1:3000/",
            method="GET",
            status_code=200,
            content_type="text/html",
            byte_size=2450,
            depth=0,
        ),
        EndpointRecord(
            url="http://127.0.0.1:3000/api/Challenges",
            method="GET",
            status_code=200,
            content_type="application/json",
            byte_size=12040,
            depth=1,
        ),
        EndpointRecord(
            url="http://127.0.0.1:3000/ftp",
            method="GET",
            status_code=200,
            content_type="text/html",
            byte_size=1120,
            depth=1,
        ),
        EndpointRecord(
            url="http://127.0.0.1:3000/rest/admin/application-version",
            method="GET",
            status_code=200,
            content_type="application/json",
            byte_size=180,
            depth=1,
        ),
        EndpointRecord(
            url="http://127.0.0.1:3000/rest/products/search",
            method="GET",
            status_code=200,
            content_type="application/json",
            byte_size=4200,
            depth=2,
        ),
        EndpointRecord(
            url="http://127.0.0.1:3000/rest/user/login",
            method="GET",
            status_code=200,
            content_type="text/html",
            byte_size=3150,
            depth=1,
        ),
    ]
    repo.save_endpoints(eng.engagement_id, routes)

    # Findings
    f1 = Finding(
        finding_id="BP-HDR-CSP-01",
        engagement_id=eng.engagement_id,
        rule_id="SEC_HDR_NO_CSP",
        title="Missing Content-Security-Policy Header",
        description="The HTTP response does not include a Content-Security-Policy header, leaving the application vulnerable to cross-site scripting (XSS).",
        category="Security Headers",
        severity=Severity.MEDIUM,
        confidence=Confidence.CONFIRMED,
        affected_urls=["http://127.0.0.1:3000/"],
        evidence_items=[
            EvidenceItem(
                url="http://127.0.0.1:3000/",
                snippet="HTTP/1.1 200 OK\nContent-Type: text/html\n(No Content-Security-Policy header returned)",
            )
        ],
        cwe_id="CWE-693",
        status=FindingStatus.RESOLVED,
        remediation="Configure a restrictive Content-Security-Policy header such as `default-src 'self'`.",
        detection_method="Passive inspection of HTTP response headers",
        reproduction_steps="Send GET request to target root and inspect response headers for Content-Security-Policy.",
        impact="Increases risk of Cross-Site Scripting (XSS) and unauthorized script injection.",
    )
    f2 = Finding(
        finding_id="BP-DIR-001",
        engagement_id=eng.engagement_id,
        rule_id="DIR_LISTING_ENABLED",
        title="Directory Listing Enabled on Web Server",
        description="The web server permits directory indexing on `/ftp`, disclosing filesystem contents and backup files.",
        category="Information Disclosure",
        severity=Severity.HIGH,
        confidence=Confidence.CONFIRMED,
        affected_urls=["http://127.0.0.1:3000/ftp"],
        evidence_items=[
            EvidenceItem(
                url="http://127.0.0.1:3000/ftp",
                snippet="HTTP/1.1 200 OK\n<h1>Index of /ftp</h1>\n<a href='/ftp/package.json.bak'>package.json.bak</a>",
            )
        ],
        cwe_id="CWE-548",
        status=FindingStatus.OPEN,
        remediation="Disable directory browsing in the web server configuration.",
        detection_method="Passive inspection of HTML body for directory index markers",
        reproduction_steps="Send GET request to /ftp and verify presence of parent directory and file links.",
        impact="Discloses internal files, backup packages, and sensitive application data.",
    )
    f3 = Finding(
        finding_id="BP-CORS-001",
        engagement_id=eng.engagement_id,
        rule_id="CORS_WILDCARD_WITH_CREDENTIALS",
        title="Insecure CORS Policy with Wildcard & Credentials",
        description="The API endpoint reflects wildcard Access-Control-Allow-Origin with Access-Control-Allow-Credentials enabled.",
        category="CORS Misconfiguration",
        severity=Severity.HIGH,
        confidence=Confidence.CONFIRMED,
        affected_urls=["http://127.0.0.1:3000/api/Challenges"],
        evidence_items=[
            EvidenceItem(
                url="http://127.0.0.1:3000/api/Challenges",
                snippet="Access-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: true",
            )
        ],
        cwe_id="CWE-942",
        status=FindingStatus.OPEN,
        remediation="Specify explicit trusted origins in `Access-Control-Allow-Origin` rather than wildcard `*` when credentials are used.",
        detection_method="Guarded active verification with simulated Origin header",
        reproduction_steps="Send GET request to /api/Challenges with Origin: https://evil.corp and inspect CORS headers.",
        impact="May allow unauthorized third-party sites to read sensitive authenticated API data.",
    )
    repo.save_findings([f1, f2, f3])


def main():
    db_file = os.path.abspath("bountypilot_visual.db")
    if os.path.exists(db_file):
        os.remove(db_file)

    os.environ["BOUNTYPILOT_DB"] = db_file
    get_database.cache_clear()
    seed_database(db_file)

    port = 8123
    server = ServerThread("127.0.0.1", port)
    server.start()
    time.sleep(2)

    base_url = f"http://127.0.0.1:{port}"
    print(f"Server started at {base_url}")

    viewports = {
        "desktop": {"width": 1400, "height": 900},
        "tablet": {"width": 820, "height": 1080},
        "mobile": {"width": 390, "height": 844},
    }

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)

            for vp_name, vp_dim in viewports.items():
                print(
                    f"Capturing screenshots for {vp_name} ({vp_dim['width']}x{vp_dim['height']})..."
                )
                page = browser.new_page(viewport=vp_dim)
                page.goto(base_url, wait_until="networkidle")
                time.sleep(1)

                # 1. Landing Page
                home_btn = page.locator("button[aria-label='BountyPilot Home']")
                if home_btn.is_visible():
                    home_btn.click()
                    time.sleep(0.5)
                page.screenshot(path=str(SCREENSHOT_DIR / f"landing_{vp_name}.png"), full_page=True)
                print(f"  - Captured landing_{vp_name}.png")

                # Return to Workbench
                launch_btn = page.get_by_role("button", name="Launch Security Workbench").first
                if launch_btn.is_visible():
                    launch_btn.click()
                    time.sleep(0.5)

                # 2. Dashboard
                page.screenshot(
                    path=str(SCREENSHOT_DIR / f"dashboard_{vp_name}.png"), full_page=True
                )
                print(f"  - Captured dashboard_{vp_name}.png")

                # Helper to navigate across viewports
                def nav_to(label: str, p=page, vpn=vp_name):
                    if vpn == "mobile":
                        menu_btn = p.locator("button[aria-label='Open Navigation Menu']")
                        menu_btn.wait_for(state="visible", timeout=4000)
                        menu_btn.click()
                        drawer = p.locator("div.relative.w-72")
                        drawer.wait_for(state="visible", timeout=4000)
                        drawer.get_by_text(label, exact=True).click()
                        time.sleep(0.5)
                    else:
                        p.locator("aside").get_by_text(label, exact=True).click()
                        time.sleep(0.5)

                # 3. Targets & Scope
                nav_to("Targets & Scope")
                page.screenshot(path=str(SCREENSHOT_DIR / f"targets_{vp_name}.png"), full_page=True)
                print(f"  - Captured targets_{vp_name}.png")

                # 4. New Assessment
                nav_to("New Assessment")
                page.screenshot(
                    path=str(SCREENSHOT_DIR / f"assessment_{vp_name}.png"), full_page=True
                )
                print(f"  - Captured assessment_{vp_name}.png")

                # 5. Route Explorer
                nav_to("Route Explorer")
                page.screenshot(path=str(SCREENSHOT_DIR / f"routes_{vp_name}.png"), full_page=True)
                print(f"  - Captured routes_{vp_name}.png")

                # 6. Findings
                nav_to("Findings")
                page.screenshot(
                    path=str(SCREENSHOT_DIR / f"findings_{vp_name}.png"), full_page=True
                )
                print(f"  - Captured findings_{vp_name}.png")

                # 7. Retesting Engine
                nav_to("Retesting Engine")
                page.screenshot(path=str(SCREENSHOT_DIR / f"retest_{vp_name}.png"), full_page=True)
                print(f"  - Captured retest_{vp_name}.png")

                # 8. Reports
                nav_to("Reports")
                page.screenshot(path=str(SCREENSHOT_DIR / f"reports_{vp_name}.png"), full_page=True)
                print(f"  - Captured reports_{vp_name}.png")

                page.close()

            browser.close()
            print("Screenshot capture completed successfully!")
    finally:
        server.stop()
        if os.path.exists(db_file):
            with contextlib.suppress(Exception):
                os.remove(db_file)


if __name__ == "__main__":
    main()
