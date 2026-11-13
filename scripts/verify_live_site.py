"""Verify the running BountyPilot application at http://127.0.0.1:8000."""

import json
from pathlib import Path

from playwright.sync_api import sync_playwright

OUTPUT_DIR = Path("docs/screenshots/live_verification")
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


def verify_site():
    base_url = "http://127.0.0.1:8000"
    results = {}

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)

        # 1. Desktop Viewport (1400x900)
        context = browser.new_context(viewport={"width": 1400, "height": 900})
        page = context.new_page()

        console_errors = []
        page.on(
            "console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None
        )
        page.on("pageerror", lambda exc: console_errors.append(str(exc)))

        # A. Root Landing Page
        print("\n--- 1. Testing Root Landing Page (/) ---")
        page.goto(f"{base_url}/", wait_until="networkidle")
        title = page.title()
        url = page.url
        h1_text = page.locator("h1").first.inner_text()
        print(f"Title: {title}")
        print(f"URL: {url}")
        print(f"H1: {h1_text}")

        # Check brand logos
        logo_count = page.locator("img[alt='BountyPilot Logo']").count()
        print(f"BountyPilot Logo img elements found: {logo_count}")
        page.screenshot(path=str(OUTPUT_DIR / "1_landing_desktop.png"), full_page=True)
        results["landing"] = {
            "title": title,
            "url": url,
            "h1": h1_text,
            "has_brand_logo": logo_count > 0,
            "logo_count": logo_count,
            "screenshot": "1_landing_desktop.png",
        }

        # B. Enter Workbench -> Dashboard
        print("\n--- 2. Navigating to Dashboard ---")
        launch_btn = page.get_by_role("button", name="Launch Security Workbench").first
        launch_btn.click()
        page.wait_for_timeout(1000)

        # Verify URL changed to /dashboard
        dash_url = page.url
        print(f"Dashboard URL: {dash_url}")
        page.screenshot(path=str(OUTPUT_DIR / "2_dashboard_desktop.png"), full_page=True)
        results["dashboard"] = {
            "url": dash_url,
            "sidebar_logo": page.locator("aside").locator("img[alt='BountyPilot Logo']").count()
            > 0,
            "screenshot": "2_dashboard_desktop.png",
        }

        # C. Targets & Scope
        print("\n--- 3. Testing Targets & Scope (/targets) ---")
        page.locator("aside").get_by_text("Targets & Scope", exact=True).click()
        page.wait_for_timeout(500)
        page.screenshot(path=str(OUTPUT_DIR / "3_targets_desktop.png"), full_page=True)
        results["targets"] = {"url": page.url, "screenshot": "3_targets_desktop.png"}

        # D. New Assessment
        print("\n--- 4. Testing New Assessment (/assessment) ---")
        page.locator("aside").get_by_text("New Assessment", exact=True).click()
        page.wait_for_timeout(500)
        page.screenshot(path=str(OUTPUT_DIR / "4_assessment_desktop.png"), full_page=True)
        results["assessment"] = {"url": page.url, "screenshot": "4_assessment_desktop.png"}

        # E. Route Explorer
        print("\n--- 5. Testing Route Explorer (/routes) ---")
        page.locator("aside").get_by_text("Route Explorer", exact=True).click()
        page.wait_for_timeout(500)
        page.screenshot(path=str(OUTPUT_DIR / "5_routes_desktop.png"), full_page=True)
        results["routes"] = {"url": page.url, "screenshot": "5_routes_desktop.png"}

        # F. Findings
        print("\n--- 6. Testing Findings (/findings) ---")
        page.locator("aside").get_by_text("Findings", exact=True).click()
        page.wait_for_timeout(500)
        page.screenshot(path=str(OUTPUT_DIR / "6_findings_desktop.png"), full_page=True)
        results["findings"] = {"url": page.url, "screenshot": "6_findings_desktop.png"}

        # G. Retesting Engine
        print("\n--- 7. Testing Retesting Engine (/retesting) ---")
        page.locator("aside").get_by_text("Retesting Engine", exact=True).click()
        page.wait_for_timeout(500)
        page.screenshot(path=str(OUTPUT_DIR / "7_retest_desktop.png"), full_page=True)
        results["retesting"] = {"url": page.url, "screenshot": "7_retest_desktop.png"}

        # H. Reports
        print("\n--- 8. Testing Reports (/reports) ---")
        page.locator("aside").get_by_text("Reports", exact=True).click()
        page.wait_for_timeout(500)
        page.screenshot(path=str(OUTPUT_DIR / "8_reports_desktop.png"), full_page=True)
        results["reports"] = {"url": page.url, "screenshot": "8_reports_desktop.png"}

        context.close()

        # 2. Mobile Viewport (390x844)
        print("\n--- 9. Testing Mobile Viewports (390x844) ---")
        m_context = browser.new_context(viewport={"width": 390, "height": 844})
        m_page = m_context.new_page()

        # Mobile Root Landing Page
        m_page.goto(f"{base_url}/", wait_until="networkidle")
        m_page.screenshot(path=str(OUTPUT_DIR / "9_landing_mobile.png"), full_page=True)
        results["landing_mobile"] = {"screenshot": "9_landing_mobile.png"}

        # Mobile Dashboard
        m_page.get_by_role("button", name="Launch Security Workbench").first.click()
        m_page.wait_for_timeout(500)
        m_page.screenshot(path=str(OUTPUT_DIR / "10_dashboard_mobile.png"), full_page=True)
        results["dashboard_mobile"] = {"screenshot": "10_dashboard_mobile.png"}

        # Open Mobile Navigation Menu
        m_page.locator("button[aria-label='Open Navigation Menu']").click()
        m_page.wait_for_timeout(400)
        m_page.screenshot(path=str(OUTPUT_DIR / "11_mobile_drawer_open.png"), full_page=True)
        results["mobile_drawer"] = {
            "drawer_logo": m_page.locator("div.relative.w-72")
            .locator("img[alt='BountyPilot Logo']")
            .count()
            > 0,
            "screenshot": "11_mobile_drawer_open.png",
        }

        m_context.close()
        browser.close()

        print("\n--- Verification Summary ---")
        print(json.dumps(results, indent=2))
        print(f"Console errors: {console_errors}")


if __name__ == "__main__":
    verify_site()
