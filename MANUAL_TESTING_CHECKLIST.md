# BountyPilot — Manual Testing Checklist

**Purpose:** Comprehensive guide for manual verification with ChatGPT.  
**Frontend URL:** `http://localhost:5173`  
**Backend URL:** `http://127.0.0.1:8000`  
**Tools Directory:** `C:\BountyPilot\tools\`  

---

## 1. Startup and Interface Verification

- [ ] **Step 1.1 — Access Frontend**
  - Navigate to `http://localhost:5173` in your web browser.
  - **Expected:** The application loads immediately without any login screen, username/password fields, or registration modals.

- [ ] **Step 1.2 — Clean Navigation Bar**
  - Inspect the top navigation bar.
  - **Expected:**
    - No `SCOPEGUARD ENFORCED` badge in the header.
    - No `AP` avatar circle.
    - No `Security Analyst` or signed-in user label.
    - Clean, modern, desktop-oriented application header with theme toggle and workspace selector.

- [ ] **Step 1.3 — Target-Independent Default Workspace**
  - View the main dashboard (`/`).
  - **Expected:**
    - The dashboard displays a general-purpose bug bounty workspace.
    - It does **NOT** pre-select "OWASP Juice Shop Q4 Review".
    - It does **NOT** hardcode `127.0.0.1` as a default production target.
    - Clean zero-result cards are displayed if no scans have been initiated yet.

---

## 2. Security Toolchain Inspection

- [ ] **Step 2.1 — Navigate to Tools Page**
  - Click on **Tools** in the sidebar navigation or browse to `http://localhost:5173/tools`.
  - **Expected:** The page lists all available assessment engines and external tools.

- [ ] **Step 2.2 — Verify Batch 1 Tools**
  - Verify each of the following tools displays an **Active** status chip with genuine installed versions:
    - **ProjectDiscovery Subfinder:** Version `2.17.0` (Active)
    - **ProjectDiscovery DNSx:** Version `1.3.1` (Active)
    - **ProjectDiscovery HTTPx:** Version `1.12.0` (Active)
    - **ProjectDiscovery Katana:** Version `1.8.0` (Active)
    - **ProjectDiscovery Nuclei:** Version `3.11.1` (Active)
    - **Native Python Engine:** Version `v4 (built-in)` (Active)

- [ ] **Step 2.3 — Verify Batch 2 Tools**
  - Verify Batch 2 external tools:
    - **ProjectDiscovery Naabu:** Version `2.7.0` (Active)
    - **Nmap Security Scanner:** Version `7.99` (Active)
    - **OWASP ZAP:** Reports **Unavailable** honestly with explanation that external daemon is not running.

---

## 3. ScopeGuard and Negative Authorization Testing

- [ ] **Step 3.1 — Cloud Metadata Defense**
  - Navigate to **Targets & Scope** (`/targets`) and click **Add Target**.
  - Enter `http://169.254.169.254/latest/meta-data/` in the Target URL field.
  - **Expected:** ScopeGuard blocks the target immediately with an SSRF alert explaining cloud metadata endpoints are strictly prohibited.

- [ ] **Step 3.2 — Loopback Protection Without Lab Mode**
  - In the Add Target wizard, enter `http://127.0.0.1:8080/` with the **Local Lab Mode** toggle turned **OFF**.
  - **Expected:** ScopeGuard blocks the target, explaining private and loopback addresses require explicit local lab authorization.

- [ ] **Step 3.3 — Local Lab Mode Authorization**
  - Turn **ON** the **Local Lab Mode** toggle and enter `http://127.0.0.1:3000/`.
  - **Expected:** ScopeGuard permits the target and allows proceeding to assessment setup.

---

## 4. Assessment Configuration and Execution

- [ ] **Step 4.1 — New Assessment Setup**
  - Navigate to **New Assessment** (`/assessments/new`).
  - Select an authorized target or configure a new test target.
  - **Expected:** All assessment configuration options are general-purpose (no hardcoded Juice Shop defaults).

- [ ] **Step 4.2 — Subfinder Source Controls & Privacy Notice**
  - In the assessment configuration options, observe the Subfinder source controls.
  - **Expected:**
    - Operational privacy notice is visible, explaining passive OSINT providers query external APIs.
    - Three-mode selector is available:
      1. *All Passive Sources*
      2. *Certificate Transparency Only (crt.sh)*
      3. *Native Python Engine Only*

- [ ] **Step 4.3 — Run Assessment via Local Lab**
  - Run the test script in a separate PowerShell window to host the mock lab:
    ```powershell
    python scripts/run_real_tool_integration_lab.py
    ```
  - **Expected:** Subprocess execution runs cleanly, discovering open port 18080, HTTP response metadata, and Nuclei findings.

---

## 5. Findings, Evidence and Retesting

- [ ] **Step 5.1 — Inspect Findings List**
  - Navigate to **Findings** in the sidebar.
  - **Expected:**
    - Findings table displays severity badges, rule IDs, affected URLs, and CVSS scores.
    - No fake or mock findings are mixed into the real assessment results.

- [ ] **Step 5.2 — Evidence Redaction**
  - Click on a finding to view its details.
  - **Expected:**
    - Evidence panel shows the raw HTTP request/response snippets.
    - Sensitive authorization headers, cookies, or secrets are redacted as `[REDACTED]`.

- [ ] **Step 5.3 — Targeted Retesting**
  - On the finding detail page, click **Retest Finding**.
  - **Expected:** The retest engine executes a targeted check against the specific URL and displays the differential status comparison (`CONFIRMED`, `RESOLVED`, or `FALSE_POSITIVE`).

---

## 6. Reporting and Export

- [ ] **Step 6.1 — Export Assessment Report**
  - Navigate to **Reports** (`/reports`).
  - Click **Export Report** and select **Markdown**.
  - **Expected:** Generates a comprehensive, clean Markdown report including executive summary, scope boundaries, methodology, discovered assets, and findings with remediation advice.

- [ ] **Step 6.2 — Verify Report Content**
  - Open the generated report.
  - **Expected:** Contains real target data, no placeholder templates, and properly formatted CVSS ratings.

---

## 7. Verification Sign-Off

| Check | Expected Result | Status |
| :--- | :--- | :--- |
| Zero Authentication Prompts | Immediate access to dashboard | [ ] |
| Target Independence | Clean default workspace | [ ] |
| Tools Operational | Batch 1 & 2 tools active & versioned | [ ] |
| ScopeGuard Enforcement | Cloud metadata & private IPs blocked | [ ] |
| Clean Build & Tests | 174 tests passing, 0 Ruff errors | [x] |
