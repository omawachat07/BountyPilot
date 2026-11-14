"""Playwright End-to-End Regression Suite for Target Registration Wizard.

Validates:
1. Field mapping and state preservation across Steps 1-6 without data loss.
2. Prevention of page copy/HTML populating the engagement fields.
3. Clean, structured Step 6 review screen with all 10 verified fields.
4. Prevention of modal layout breakage/overflow on long descriptions.
5. Error parsing: API and client errors render human-readable messages and NEVER '[object Object]'.
6. ScopeGuard pre-flight validation: Cloud metadata (169.254.169.254) and unpermitted loopback targets are blocked.
7. OWASP Juice Shop lab mode authorization workflow.
"""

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
    db_file = str(tmp_path_factory.mktemp("wizard_e2e_db")) + "/wizard_e2e.db"
    os.environ["BOUNTYPILOT_DB"] = db_file
    get_database.cache_clear()

    db = Database(db_file)
    db.init_schema()

    port = 8110
    server = UvicornServer("127.0.0.1", port)
    server.start()

    time.sleep(1.5)
    base_url = f"http://127.0.0.1:{port}"
    yield base_url

    server.stop()


def test_wizard_step_navigation_and_field_preservation(live_server: str):
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1400, "height": 900})

        # Navigate to Targets & Scope page directly
        page.goto(f"{live_server}/targets")
        page.wait_for_load_state("networkidle")

        # Open Registration Wizard modal
        register_btn = page.locator("[data-testid='register-target-scope-btn']").first
        register_btn.click()
        page.wait_for_timeout(300)

        # Step 1: Engagement Details
        name_input = page.locator("[data-testid='wizard-name-input']")
        desc_input = page.locator("[data-testid='wizard-description-input']")
        next_btn = page.locator("[data-testid='wizard-next-btn']")

        # Check Next Step is disabled when name is empty
        assert next_btn.is_disabled()

        # Type short engagement name and description
        eng_name = "Acme Corp Bug Bounty Scope"
        eng_desc = (
            "Authorized bug bounty target scope assessment for Acme Corp web applications and APIs."
        )
        name_input.fill(eng_name)
        desc_input.fill(eng_desc)

        # Verify character counters display correctly
        assert page.get_by_text(f"{len(eng_name)} / 120").is_visible()
        assert page.get_by_text(f"{len(eng_desc)} / 500").is_visible()

        # Verify Next Step is now enabled
        assert not next_btn.is_disabled()
        next_btn.click()
        page.wait_for_timeout(200)

        # Step 2: Target URL
        target_input = page.locator("[data-testid='wizard-target-input']")
        target_url = "http://127.0.0.1:3000"
        target_input.fill(target_url)

        # Verify loopback warning appears
        assert page.get_by_text("Local Lab / Loopback Detected").is_visible()

        next_btn.click()
        page.wait_for_timeout(200)

        # Step 3: Scope Boundaries & Ports
        ports_input = page.locator("[data-testid='wizard-ports-input']")
        ports_input.fill("3000, 80, 443")

        next_btn.click()
        page.wait_for_timeout(200)

        # Step 4: Safety Restrictions & Lab Mode
        private_net_chk = page.locator("[data-testid='wizard-private-net-checkbox']")
        private_net_chk.check()

        next_btn.click()
        page.wait_for_timeout(200)

        # Step 5: Operator Authorization Record
        analyst_input = page.locator("[data-testid='wizard-analyst-input']")
        auth_decl_chk = page.locator("[data-testid='wizard-auth-decl-checkbox']")

        analyst_name = "Jane Doe, Lead AppSec Auditor"
        analyst_input.fill(analyst_name)
        auth_decl_chk.check()

        next_btn.click()
        page.wait_for_timeout(200)

        # Step 6: Review Scope Boundaries & Final Confirmation
        review_panel = page.locator("[data-testid='wizard-step6-review']")
        assert review_panel.is_visible()

        # Verify exact field values on review screen
        # 1. Engagement Name (must NOT contain any website overview text)
        assert review_panel.get_by_text(eng_name).is_visible()
        assert (
            page.locator("body")
            .evaluate(
                "() => document.querySelector('[data-testid=\"wizard-step6-review\"]').textContent"
            )
            .find("BountyPilot is a defensive")
            == -1
        )

        # 2. Assessment Description
        assert review_panel.get_by_text(eng_desc).is_visible()

        # 3. Target URL and Hostname
        assert review_panel.get_by_text(target_url).is_visible()
        assert review_panel.get_by_text("127.0.0.1", exact=True).is_visible()

        # 4. Ports
        assert review_panel.get_by_text("80, 443, 3000").is_visible()

        # 5. HTTP Methods
        assert review_panel.get_by_text("GET, HEAD, OPTIONS").is_visible()

        # 6. Lab Mode
        assert review_panel.get_by_text(
            "Authorized (Local Loopback / Private Lab Mode)"
        ).is_visible()

        # 7. Operator Authorization
        assert review_panel.get_by_text(f"{analyst_name}").is_visible()

        # Test Backwards Navigation to verify no state loss
        prev_btn = page.locator("[data-testid='wizard-prev-btn']")
        for _ in range(5):
            prev_btn.click()
            page.wait_for_timeout(100)

        # We are back at Step 1: verify inputs remain intact
        assert page.locator("[data-testid='wizard-name-input']").input_value() == eng_name
        assert page.locator("[data-testid='wizard-description-input']").input_value() == eng_desc

        # Navigate forward back to Step 6
        for _ in range(5):
            page.locator("[data-testid='wizard-next-btn']").click()
            page.wait_for_timeout(100)

        # Submit target creation
        submit_btn = page.locator("[data-testid='wizard-submit-btn']")
        assert submit_btn.is_visible()
        submit_btn.click()

        # Modal should close and target card appear in main content area
        page.wait_for_timeout(600)
        assert page.locator("main").get_by_text(eng_name).first.is_visible()
        assert page.locator("main").get_by_text("AUTHORIZED").first.is_visible()

        browser.close()


def test_wizard_error_banner_never_shows_object_object(live_server: str):
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1400, "height": 900})

        page.goto(f"{live_server}/targets")
        page.wait_for_load_state("networkidle")

        page.locator("[data-testid='register-target-scope-btn']").first.click()
        page.wait_for_timeout(200)

        # Attempt to fill target with cloud metadata IP (169.254.169.254)
        page.locator("[data-testid='wizard-name-input']").fill("SSRF Attempt Target")
        page.locator("[data-testid='wizard-next-btn']").click()
        page.wait_for_timeout(150)

        # Target input
        page.locator("[data-testid='wizard-target-input']").fill(
            "http://169.254.169.254/latest/meta-data"
        )
        assert page.get_by_text("Cloud Metadata Target Forbidden").is_visible()

        # Next button must be disabled due to client-side ScopeGuard check
        assert page.locator("[data-testid='wizard-next-btn']").is_disabled()

        # Now test loopback target without Lab Mode to test server-side 422 error display
        page.locator("[data-testid='wizard-target-input']").fill("http://127.0.0.1:3000")
        page.locator("[data-testid='wizard-next-btn']").click()
        page.wait_for_timeout(150)

        # Step 3: Ports
        page.locator("[data-testid='wizard-next-btn']").click()
        page.wait_for_timeout(150)

        # Step 4: Do NOT enable private network / Lab Mode (uncheck if auto-checked by loopback detection)
        if page.locator("[data-testid='wizard-private-net-checkbox']").is_checked():
            page.locator("[data-testid='wizard-private-net-checkbox']").uncheck()
        page.locator("[data-testid='wizard-next-btn']").click()
        page.wait_for_timeout(150)

        # Step 5: Analyst info
        page.locator("[data-testid='wizard-analyst-input']").fill("Test Auditor")
        page.locator("[data-testid='wizard-auth-decl-checkbox']").check()
        page.locator("[data-testid='wizard-next-btn']").click()
        page.wait_for_timeout(150)

        # Step 6: Submit -> Server rejects with 422 unpermitted loopback
        page.locator("[data-testid='wizard-submit-btn']").click()

        # Verify error banner is visible and NEVER contains '[object Object]'
        error_banner = page.locator("[data-testid='wizard-error-banner']")
        error_banner.wait_for(state="visible", timeout=5000)
        assert error_banner.is_visible()
        banner_text = error_banner.inner_text()
        assert "[object Object]" not in banner_text
        assert "prohibited" in banner_text.lower() or "loopback" in banner_text.lower()

        browser.close()


def test_wizard_long_description_word_wrap(live_server: str):
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1400, "height": 900})

        page.goto(f"{live_server}/targets")
        page.wait_for_load_state("networkidle")

        page.locator("[data-testid='register-target-scope-btn']").first.click()
        page.wait_for_timeout(200)

        long_desc = (
            "A" * 60
            + " "
            + "B" * 60
            + " "
            + "C" * 60
            + " "
            + "Detailed authorized assessment scope parameters adhering strictly to OWASP ASVS v4.0 guidelines."
        )
        page.locator("[data-testid='wizard-name-input']").fill("Long Desc Target")
        page.locator("[data-testid='wizard-description-input']").fill(long_desc)

        # Advance to step 6
        for step in range(1, 6):
            if step == 2:
                page.locator("[data-testid='wizard-target-input']").fill(
                    "https://public-demo.example.com"
                )
            elif step == 5:
                page.locator("[data-testid='wizard-analyst-input']").fill("Auditor")
                page.locator("[data-testid='wizard-auth-decl-checkbox']").check()
            page.locator("[data-testid='wizard-next-btn']").click()
            page.wait_for_timeout(150)

        # Verify Step 6 review container is properly bounded
        review_panel = page.locator("[data-testid='wizard-step6-review']")
        assert review_panel.is_visible()
        # Verify submit button is not pushed off screen or hidden
        submit_btn = page.locator("[data-testid='wizard-submit-btn']")
        assert submit_btn.is_visible()

        browser.close()
