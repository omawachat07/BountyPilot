"""Script to capture a verified visual screenshot of the Step 6 review dialog in BountyPilot."""

import os
import time

from playwright.sync_api import sync_playwright


def main():
    os.makedirs("docs/screenshots", exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 900})

        page.goto("http://127.0.0.1:8000/targets")
        page.wait_for_load_state("networkidle")
        time.sleep(1)

        # Open wizard
        page.locator("[data-testid='register-target-scope-btn']").first.click()
        time.sleep(0.5)

        # Step 1
        page.locator("[data-testid='wizard-name-input']").fill(
            "OWASP Juice Shop — Local Assessment"
        )
        page.locator("[data-testid='wizard-description-input']").fill(
            "Authorized defensive vulnerability review focusing on authentication, injection, and broken access controls."
        )
        page.locator("[data-testid='wizard-next-btn']").click()
        time.sleep(0.3)

        # Step 2
        page.locator("[data-testid='wizard-target-input']").fill("http://127.0.0.1:3000")
        page.locator("[data-testid='wizard-next-btn']").click()
        time.sleep(0.3)

        # Step 3
        page.locator("[data-testid='wizard-ports-input']").fill("3000, 80, 443")
        page.locator("[data-testid='wizard-next-btn']").click()
        time.sleep(0.3)

        # Step 4
        page.locator("[data-testid='wizard-private-net-checkbox']").check()
        page.locator("[data-testid='wizard-next-btn']").click()
        time.sleep(0.3)

        # Step 5
        page.locator("[data-testid='wizard-analyst-input']").fill("Lead Security Auditor")
        page.locator("[data-testid='wizard-auth-decl-checkbox']").check()
        page.locator("[data-testid='wizard-next-btn']").click()
        time.sleep(0.5)

        # Step 6 is now open
        page.screenshot(path="docs/screenshots/wizard_step6_verified.png", full_page=False)
        print("Screenshot saved to docs/screenshots/wizard_step6_verified.png")
        browser.close()


if __name__ == "__main__":
    main()
