"""Visual QA and Multi-Viewport Screenshot Capture for BountyPilot UI Redesign (OpenDesign-style)."""

import contextlib
import os
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

from playwright.sync_api import sync_playwright

from bountypilot.core.enums import (
    AssessmentStatus,
    AuditEventType,
    Confidence,
    FindingStatus,
    Severity,
)
from bountypilot.core.models import AuditEvent, AuthorizationRecord, TargetDefinition
from bountypilot.crawler.models import EndpointRecord
from bountypilot.engagements.models import Engagement
from bountypilot.findings.models import EvidenceItem, Finding
from bountypilot.storage.database import Database
from bountypilot.storage.repository import Repository

VIEWPORTS = {
    "desktop": {"width": 1400, "height": 900},
    "tablet": {"width": 820, "height": 1080},
    "mobile": {"width": 390, "height": 844},
}

SCREENSHOT_DIR = Path(__file__).resolve().parent.parent / "docs" / "screenshots"


def setup_mock_database(db_path: str) -> None:
    """Populate isolated database with deterministic mock security data."""
    db = Database(db_path)
    repo = Repository(db)

    # 1. Pending / Unauthorized Engagement
    target_unauth = TargetDefinition(
        raw_target="https://staging-api.internal.corp",
        normalized_url="https://staging-api.internal.corp/",
        scheme="https",
        hostname="staging-api.internal.corp",
        port=443,
        allow_subdomains=True,
        allow_private_network=False,
        allowed_ports=[443],
    )
    eng2 = Engagement(
        name="Staging API Gateway Review",
        description="Pre-deployment API perimeter evaluation.",
        target_definition=target_unauth,
        status=AssessmentStatus.PENDING,
    )
    repo.save_engagement(eng2)

    # 2. Authorized Active Engagement
    target_auth = TargetDefinition(
        raw_target="https://portal.internal.corp:8443",
        normalized_url="https://portal.internal.corp:8443/",
        scheme="https",
        hostname="portal.internal.corp",
        port=8443,
        allow_subdomains=False,
        allow_private_network=True,
        allowed_ports=[80, 443, 8443],
    )
    auth_rec = AuthorizationRecord(
        analyst_name="Marcus Vance",
        target_summary="https://portal.internal.corp:8443/",
        assertion_text="Authorized defensive web application security assessment per Work Order #SEC-2026-88.",
    )
    eng1 = Engagement(
        name="Internal Portal Defensive Assessment",
        description="Comprehensive configuration and header posture audit for quarterly compliance.",
        target_definition=target_auth,
        authorization=auth_rec,
        status=AssessmentStatus.COMPLETED,
    )
    repo.save_engagement(eng1)

    # 3. Discovered Endpoints
    endpoints = [
        EndpointRecord(
            url="https://portal.internal.corp:8443/login",
            method="GET",
            status_code=200,
            content_type="text/html",
            byte_size=1420,
            response_time_ms=24.5,
            depth=0,
            headers={"Server": "nginx/1.24.0", "Content-Type": "text/html"},
        ),
        EndpointRecord(
            url="https://portal.internal.corp:8443/dashboard",
            method="GET",
            status_code=302,
            content_type="text/html",
            byte_size=420,
            response_time_ms=18.2,
            depth=1,
            headers={"Location": "/login", "Server": "nginx/1.24.0"},
        ),
        EndpointRecord(
            url="https://portal.internal.corp:8443/api/v1/auth/session",
            method="GET",
            status_code=200,
            content_type="application/json",
            byte_size=580,
            response_time_ms=12.1,
            depth=1,
            headers={
                "Set-Cookie": "sessionid=[REDACTED]; Path=/; HttpOnly",
                "Content-Type": "application/json",
            },
        ),
        EndpointRecord(
            url="https://portal.internal.corp:8443/admin/files/",
            method="GET",
            status_code=200,
            content_type="text/html",
            byte_size=3100,
            response_time_ms=31.0,
            depth=2,
            headers={"Server": "nginx/1.24.0", "Content-Type": "text/html"},
        ),
    ]
    repo.save_endpoints(eng1.engagement_id, endpoints)

    # 4. Security Findings with Evidence
    ev1 = EvidenceItem(
        url="https://portal.internal.corp:8443/admin/files/",
        snippet="Index of /admin/files/\n[DIR] backups/    2026-10-12 14:02\n[DIR] exports/    2026-10-14 09:15",
    )
    f1 = Finding(
        finding_id="BP-DIR-001",
        engagement_id=eng1.engagement_id,
        rule_id="DIRECTORY_LISTING",
        title="Web Server Directory Listing Enabled",
        description="The web server exposes directory index contents, disclosing filesystem layout and internal files.",
        category="Information Disclosure",
        severity=Severity.MEDIUM,
        confidence=Confidence.CONFIRMED,
        affected_urls=["https://portal.internal.corp:8443/admin/files/"],
        evidence_items=[ev1],
        detection_method="Passive pattern matching against response body",
        reproduction_steps="Send HTTP GET request to /admin/files/ and observe HTML directory table.",
        impact="Unauthenticated reconnaissance of sensitive backup archives and configuration exports.",
        remediation="Disable autoindex directive in web server configuration (e.g. 'autoindex off;' in nginx).",
        cwe_id="CWE-548",
        heuristic_score=5.8,
        status=FindingStatus.OPEN,
    )

    ev2 = EvidenceItem(
        url="https://portal.internal.corp:8443/api/v1/auth/session",
        snippet="Set-Cookie: sessionid=[REDACTED]; Path=/; HttpOnly\nNote: 'Secure' attribute is absent over HTTPS endpoint.",
    )
    f2 = Finding(
        finding_id="BP-CK-002",
        engagement_id=eng1.engagement_id,
        rule_id="COOKIE_MISSING_SECURE",
        title="Session Cookie Missing Secure Flag",
        description="A session token cookie is issued without the mandatory 'Secure' attribute.",
        category="Session Management",
        severity=Severity.MEDIUM,
        confidence=Confidence.CONFIRMED,
        affected_urls=["https://portal.internal.corp:8443/api/v1/auth/session"],
        evidence_items=[ev2],
        detection_method="Passive inspection of Set-Cookie response header",
        reproduction_steps="Inspect Set-Cookie header on GET /api/v1/auth/session; verify absence of '; Secure'.",
        impact="Session token may be transmitted over unencrypted HTTP channels during cleartext downgrades.",
        remediation="Append '; Secure' attribute to all Set-Cookie headers in authentication middleware.",
        cwe_id="CWE-614",
        heuristic_score=5.2,
        status=FindingStatus.OPEN,
    )

    ev3 = EvidenceItem(
        url="https://portal.internal.corp:8443/login",
        snippet="HTTP Response Headers:\nServer: nginx/1.24.0\nStrict-Transport-Security: [ABSENT]",
    )
    f3 = Finding(
        finding_id="BP-HDR-003",
        engagement_id=eng1.engagement_id,
        rule_id="HEADER_MISSING_HSTS",
        title="Missing Strict-Transport-Security (HSTS) Header",
        description="HTTPS server does not advertise HTTP Strict Transport Security, allowing potential SSL stripping.",
        category="Transport Security",
        severity=Severity.LOW,
        confidence=Confidence.CONFIRMED,
        affected_urls=["https://portal.internal.corp:8443/login"],
        evidence_items=[ev3],
        detection_method="Passive response header inspection",
        reproduction_steps="Request HTTPS root; observe missing Strict-Transport-Security response header.",
        impact="Clients may attempt initial connections over insecure HTTP before redirecting.",
        remediation="Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' to all HTTPS responses.",
        cwe_id="CWE-319",
        heuristic_score=2.4,
        status=FindingStatus.OPEN,
    )

    ev4 = EvidenceItem(
        url="https://portal.internal.corp:8443/",
        snippet="Server: nginx/1.24.0 (Ubuntu Linux)",
    )
    f4 = Finding(
        finding_id="BP-DIS-004",
        engagement_id=eng1.engagement_id,
        rule_id="SERVER_BANNER_DISCLOSURE",
        title="Detailed Web Server Banner Disclosure",
        description="The web server banner exposes exact software vendor and patch level.",
        category="Information Disclosure",
        severity=Severity.INFORMATIONAL,
        confidence=Confidence.CONFIRMED,
        affected_urls=["https://portal.internal.corp:8443/"],
        evidence_items=[ev4],
        detection_method="Passive banner inspection",
        reproduction_steps="Send HEAD / and inspect Server header value.",
        impact="Assists attackers in targeting version-specific known CVEs.",
        remediation="Configure 'server_tokens off;' in nginx configuration.",
        cwe_id="CWE-200",
        heuristic_score=1.0,
        status=FindingStatus.RESOLVED,
        status_notes="Server tokens masked by edge proxy.",
    )

    repo.save_findings([f1, f2, f3, f4])

    # 5. Audit Events
    repo.save_audit_event(
        AuditEvent(
            engagement_id=eng1.engagement_id,
            event_type=AuditEventType.ENGAGEMENT_CREATED,
            description="Created engagement 'Internal Portal Defensive Assessment'.",
            details={"target": target_auth.normalized_url},
        )
    )
    repo.save_audit_event(
        AuditEvent(
            engagement_id=eng1.engagement_id,
            event_type=AuditEventType.AUTHORIZATION_RECORDED,
            description=f"Authorization recorded for analyst '{auth_rec.analyst_name}'.",
            details={"analyst": auth_rec.analyst_name},
        )
    )
    repo.save_audit_event(
        AuditEvent(
            engagement_id=eng1.engagement_id,
            event_type=AuditEventType.ASSESSMENT_COMPLETED,
            description="Assessment completed with 4 consolidated findings.",
            details={"endpoints": len(endpoints), "findings": 4},
        )
    )
    db.close()


def main() -> None:
    SCREENSHOT_DIR.mkdir(parents=True, exist_ok=True)

    # Setup isolated test database
    fd, db_path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    setup_mock_database(db_path)

    port = 8599
    env = os.environ.copy()
    env["BOUNTYPILOT_DB"] = db_path

    cmd = [
        sys.executable,
        "-m",
        "streamlit",
        "run",
        "src/bountypilot/ui/app.py",
        "--server.headless",
        "true",
        "--server.address",
        "127.0.0.1",
        "--server.port",
        str(port),
    ]

    print(f"[Visual QA] Starting Streamlit test instance on 127.0.0.1:{port} with DB {db_path}...")
    proc = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    try:
        # Wait for Streamlit to be ready
        time.sleep(4)

        pages = [
            ("overview", "Overview"),
            ("engagements", "Engagements"),
            ("assessment", "Assessment"),
            ("endpoints", "Endpoint Inventory"),
            ("findings", "Findings"),
            ("reports", "Reports"),
            ("history", "History & Settings"),
        ]

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)

            for vp_name, vp_dim in VIEWPORTS.items():
                print(
                    f"[Visual QA] Capturing {vp_name.upper()} ({vp_dim['width']}x{vp_dim['height']})..."
                )
                context = browser.new_context(viewport=vp_dim)
                page = context.new_page()

                page.goto(f"http://127.0.0.1:{port}", wait_until="networkidle", timeout=15000)
                time.sleep(1)

                for page_slug, nav_label in pages:
                    print(f"  - Navigating to '{nav_label}'...")
                    target_url = f"http://127.0.0.1:{port}/?page={urllib.parse.quote(nav_label)}"
                    page.goto(target_url, wait_until="load", timeout=15000)
                    time.sleep(1)

                    # On engagements page, expand the first expander
                    if page_slug == "engagements":
                        try:
                            exp = page.locator('div[data-testid="stExpander"]').first
                            if exp.is_visible():
                                exp.locator("summary").click(force=True, timeout=3000)
                                time.sleep(0.5)
                        except Exception:
                            pass

                    # On findings page, expand the first finding to capture evidence inspection view
                    if page_slug == "findings":
                        try:
                            first_expander = page.locator('div[data-testid="stExpander"]').first
                            if first_expander.is_visible():
                                first_expander.locator("summary").click(force=True, timeout=3000)
                                time.sleep(0.5)
                        except Exception:
                            pass

                    # On reports page, test selecting Sanitized HTML format
                    if page_slug == "reports":
                        try:
                            html_radio = page.locator('label:has-text("Sanitized HTML")')
                            if html_radio.is_visible():
                                html_radio.click(force=True, timeout=3000)
                                time.sleep(1)
                        except Exception:
                            pass

                    # Take screenshot
                    shot_path = SCREENSHOT_DIR / f"{page_slug}_{vp_name}.png"
                    page.screenshot(path=str(shot_path), full_page=True)
                    print(f"    Saved: {shot_path.name}")

                context.close()

            browser.close()
            print("[Visual QA] All multi-viewport screenshots captured successfully!")

    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except Exception:
            proc.kill()
        if os.path.exists(db_path):
            with contextlib.suppress(OSError):
                os.remove(db_path)


if __name__ == "__main__":
    main()
