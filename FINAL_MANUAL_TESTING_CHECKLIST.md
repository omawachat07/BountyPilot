# BOUNTYPILOT — FINAL MANUAL TESTING CHECKLIST

This checklist guides the analyst through manual end-to-end testing of BountyPilot v2.0.0.

---

## 1. Environment & Service Prerequisites

Verify that the local workbench services are running:

| Service | Target URL | Expected Response |
|---|---|---|
| **Vite Frontend** | `http://localhost:5173/` | BountyPilot Single-User Dark Slate Workbench UI |
| **FastAPI Backend** | `http://127.0.0.1:8000/api/tools` | Status JSON listing all active tools (`subfinder`, `dnsx`, `httpx`, `katana`, `nuclei`, `naabu`, `nmap`) |
| **Juice Shop Lab** | `http://127.0.0.1:3000/` | OWASP Juice Shop v17.1.1 SPA |

---

## 2. Step-by-Step Manual Verification

### Step 1: Landing Page & Workbench Launch
1. Open a browser and navigate to: `http://localhost:5173/`
2. Verify that the hero landing page renders with the brand mark, feature cards, and zero login prompts.
3. Click **"Launch Workbench"** (or navigate to `http://localhost:5173/dashboard`).
4. Confirm the workbench opens directly into single-user mode.

### Step 2: Targets & Scope Wizard
1. In the sidebar, click **"Targets & Scope"** (`/targets`).
2. Click **"New Target"** to open the 6-step Target Wizard.
3. **Step 1 (Basic Details):** Enter Target Name: `Local Integration Lab`, Target URL: `http://127.0.0.1:3000`.
4. **Step 2 (Scope & Network):** Notice that `127.0.0.1` triggers the private network indicator. Check the box **"Allow Loopback / Private Network for Authorized Lab Testing"**.
5. **Step 3 (Authentication):** Select "Unauthenticated / Public Assessment".
6. **Step 4 (Assessment Profile):** Choose "Standard Web AppSec Audit".
7. **Step 5 (Advanced Settings):** Leave default non-destructive verbs (`GET, HEAD, OPTIONS`).
8. **Step 6 (Review & Authorize):** Enter Analyst Name: `Security Analyst`, check the authorization assertion box, and click **"Create & Authorize Target"**.
9. Verify the target appears in the target dropdown selector with an `AUTHORIZED` green badge.

### Step 3: Launch Assessment
1. In the sidebar, click **"New Assessment"** (`/assessment`).
2. Verify the streamlined 6-control view is displayed (Assessment Scope, Engine Selection, Crawler Depth, Safe Checks, Concurrency, Run Button).
3. Ensure the active target is `Local Integration Lab`.
4. Click **"Start Assessment"**.
5. Observe live execution telemetry: endpoint discovery, check dispatch, and completion notification.

### Step 4: Route Explorer & Surface Analysis
1. In the sidebar, click **"Route Explorer"** (`/routes`).
2. Verify that discovered endpoints are listed:
   - `http://127.0.0.1:3000/` (200 OK)
   - `http://127.0.0.1:3000/rest/admin/application-version` (200 OK)
   - `http://127.0.0.1:3000/api/Challenges` (200 OK)
   - `http://127.0.0.1:3000/ftp` (200 OK)
   - `http://127.0.0.1:3000/rest/products/search` (200 OK)
   - `http://127.0.0.1:3000/rest/user/login` (200 OK)
3. Click on any route to inspect response headers and body preview.

### Step 5: Findings Catalog & Root-Cause Grouping
1. In the sidebar, click **"Findings"** (`/findings`).
2. Verify that findings are sorted by severity descending (High, Medium, Low, Informational).
3. Notice that redundant header observations are grouped under primary root causes (`RC-SEC-HEADERS`).
4. Click on **"Missing Content-Security-Policy"** to open finding details:
   - Verify sanitized request and response evidence snippets.
   - Verify OWASP category (`A05:2021-Security Misconfiguration`) and WSTG ID (`WSTG-CONF-07`).
   - Notice the exact reproduction curl command.

### Step 6: Fix & Retest Engine (Before/After Diffing)
1. In a terminal or PowerShell, simulate developer remediation by triggering the lab fix:
   ```powershell
   curl.exe http://127.0.0.1:3000/lab/apply-fix
   ```
2. In the workbench UI, click **"Retest Findings"** in the sidebar (`/retest`).
3. Select the **"Missing Content-Security-Policy"** finding.
4. Enter an Analyst Note: `Developer deployed global Content-Security-Policy header`.
5. Click **"Dispatch Targeted Retest"**.
6. Verify:
   - Retest Status changes from `OPEN` to `RESOLVED`.
   - Outcome badge displays green `RESOLVED`.
   - Side-by-side Evidence Diff highlights the newly added `Content-Security-Policy: default-src 'self'` header.

### Step 7: Dedicated AI Intelligence Page
1. In the sidebar under **ANALYSIS & AUDIT**, click **"AI Intelligence"** (`/ai`).
2. Verify the AI Provider card displays either the active provider or the built-in offline heuristic engine.
3. In **Finding Triage & False-Positive Analyzer**:
   - Select a finding from the dropdown.
   - Select Asset Criticality: `High (Production Customer Data)`.
   - Click **"Run AI Triage & False-Positive Verification"**.
   - Review:
     - Technical threat model and safe verification steps.
     - False-positive anomaly indicators and missing evidence recommendations.
     - Contextual priority scoring.
     - Multi-framework remediation code (switch between Nginx, FastAPI, Express).
     - Click the copy button to verify clipboard copy.
4. Click the **"OWASP Top 10 for LLM Assessment"** tab:
   - Review AI/LLM vulnerability cards (prompt injection, instruction disclosure, insecure output).
5. Click the **"Disclosure Summary Drafter"** tab:
   - Click **"Generate Disclosure Summary"**.
   - Review the generated executive responsible disclosure text and verify one-click copy.

### Step 8: Multi-Format Reports Export
1. In the sidebar, click **"Reports"** (`/reports`).
2. Under Report Formats:
   - Click **"Download PDF"**: Verify the 7-page PDF report downloads and opens in your PDF viewer.
   - Click **"View HTML Report"**: Verify the interactive standalone report renders in a new tab.
   - Click **"Download JSON"**: Verify structured JSON data is returned.
   - Click **"Download Markdown"**: Verify clean markdown text suitable for disclosure tickets.

### Step 9: Interoperability Verification
1. Test Burp Suite export API:
   - Navigate to `http://127.0.0.1:8000/api/interop/burp/export-xml/{engagement_id}` in your browser.
   - Confirm valid Burp-compatible XML `<issues>` file is downloaded.
2. Test Burp Suite JSON export API:
   - Navigate to `http://127.0.0.1:8000/api/interop/burp/export-json/{engagement_id}`.
   - Confirm standardized JSON defect list is returned.

---

## 3. Success Criteria Checklist

- [ ] All 3 services (Vite, FastAPI, Juice Shop) are running.
- [ ] No login prompt or authentication wall appears.
- [ ] Target Wizard enforces private network gating.
- [ ] Katana, HTTPx, and Native Analyzers discover endpoints and execute checks.
- [ ] Findings deduplicate into primary root causes with no 404 false positives.
- [ ] Fix & Retest verifies remediation with automated evidence diffing.
- [ ] AI Intelligence page functions offline with multi-framework remediation code.
- [ ] PDF, HTML, JSON, and Markdown reports export cleanly.
- [ ] Burp Suite interoperability endpoints export valid defect data.
