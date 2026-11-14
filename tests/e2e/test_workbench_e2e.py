"""Playwright End-to-End tests for BountyPilot Web Platform & Workbench."""

import os
import threading
import time

import pytest
import uvicorn
from playwright.sync_api import sync_playwright

from bountypilot.api.app import app
from bountypilot.api.database import get_database
from bountypilot.storage.database import Database


class UvicornServer(threading.Thread):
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


@pytest.fixture(scope="module")
def live_server(tmp_path_factory: pytest.TempPathFactory):
    db_file = str(tmp_path_factory.mktemp("e2e_db")) + "/e2e.db"
    os.environ["BOUNTYPILOT_DB"] = db_file
    get_database.cache_clear()

    db = Database(db_file)
    db.init_schema()

    port = 8099
    server = UvicornServer("127.0.0.1", port)
    server.start()

    # Wait for server to listen
    time.sleep(1.5)
    base_url = f"http://127.0.0.1:{port}"
    yield base_url

    server.stop()


def test_public_and_workbench_ui_flow(live_server: str, tmp_path: object):
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1400, "height": 900})

        # 1. Navigate to root application
        page.goto(live_server)
        page.wait_for_load_state("networkidle")

        # 2. Check title
        assert "BountyPilot" in page.title()

        # 3. Check Logo
        logo = page.locator("img[alt='BountyPilot Logo']").first
        assert logo.is_visible()

        # 4. Verify Landing Page features
        assert page.get_by_text("DEFENSIVE APPSEC PLATFORM").first.is_visible()
        assert page.get_by_text("Target Scope Flexibility").first.is_visible()

        # Click CTA to enter Workbench
        workbench_cta = page.get_by_role("button", name="Launch Security Workbench").first
        workbench_cta.click()
        page.wait_for_timeout(500)

        # 5. Verify Sidebar Navigation items exist (Engine Diagnostics removed from public customer nav)
        sidebar = page.locator("aside")
        assert sidebar.is_visible()
        assert sidebar.get_by_text("Dashboard").is_visible()
        assert sidebar.get_by_text("Targets & Scope").is_visible()
        assert sidebar.get_by_text("New Assessment").is_visible()
        assert sidebar.get_by_text("Route Explorer").is_visible()
        assert sidebar.get_by_text("Findings", exact=True).is_visible()
        assert sidebar.get_by_text("Retest Findings").is_visible()
        assert sidebar.get_by_text("Reports").is_visible()
        assert sidebar.get_by_text("Scan History").is_visible()
        assert sidebar.get_by_text("Methodology & Docs").is_visible()
        assert sidebar.get_by_text("AI Intelligence").is_visible()
        assert sidebar.get_by_text("Settings").count() == 0
        assert sidebar.get_by_text("Engine Diagnostics").count() == 0

        # 6. Test AI Intelligence page
        sidebar.get_by_text("AI Intelligence").click()
        page.wait_for_timeout(400)
        assert page.get_by_text("AI Intelligence & Triage Workbench").is_visible()

        # 7. Test Methodology & Docs page
        sidebar.get_by_text("Methodology & Docs").click()
        page.wait_for_timeout(400)
        assert page.get_by_text("169.254.169.254").is_visible()
        assert page.get_by_text("Assessment Methodology & Standards").is_visible()

        # 8. Test Direct Diagnostics Route (/diagnostics)
        page.goto(f"{live_server}/diagnostics")
        page.wait_for_timeout(500)
        assert page.get_by_text("Interactive ScopeGuard Tester").is_visible()
        eval_btn = page.get_by_role("button", name="Evaluate Scope Decision")
        eval_btn.click()
        page.wait_for_timeout(800)
        assert page.get_by_text("DECISION:").is_visible()

        # 9. Capture verified screenshot of workbench
        screenshot_path = str(tmp_path) + "/bountypilot_workbench.png"
        page.screenshot(path=screenshot_path)
        assert os.path.exists(screenshot_path)

        browser.close()
